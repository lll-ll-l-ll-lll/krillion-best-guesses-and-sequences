//! Resumable radius-two enumeration with final no-x/no-z and certified bounds.
//! Cursor positions are deterministic preorder ordinals of length-feasible
//! edit-path nodes. Commit every returned survivor before advancing the cursor.
//! Deduplication is local to one chunk; callers deduplicate across chunks.
use std::collections::{HashMap,HashSet};
use std::fs;
use std::io;
use std::time::Instant;

const VERSION:&str="anchor-filtered-stream-v1";
const WIDTH:usize=12;
const CUTOFF:u64=79;
fn bad(s:&str)->io::Error {io::Error::new(io::ErrorKind::InvalidInput,s)}
fn hex(s:&str)->String {s.as_bytes().iter().map(|b|format!("{b:02x}")).collect()}
fn unhex(s:&str)->io::Result<String> {
    if s.len()%2!=0 {return Err(bad("odd hexadecimal length"));}
    let bytes=s.as_bytes().chunks_exact(2).map(|p|std::str::from_utf8(p).ok()
        .and_then(|v|u8::from_str_radix(v,16).ok()).ok_or_else(||bad("invalid hex")))
        .collect::<Result<Vec<_>,_>>()?;
    String::from_utf8(bytes).map_err(|_|bad("invalid UTF-8"))
}
fn read_alphabet(path:&str)->io::Result<Vec<char>> {
    let text=fs::read_to_string(path)?;let mut alphabet=Vec::new();
    for line in text.lines() {
        let mut cs=line.chars();let c=cs.next().ok_or_else(||bad("empty alphabet line"))?;
        if cs.next().is_some()||c.is_whitespace()||c.to_lowercase().collect::<String>()!=c.to_string() {
            return Err(bad("alphabet requires one lowercase nonspace Unicode scalar per line"));
        }alphabet.push(c);
    }
    if alphabet.is_empty()||alphabet.len()>65535||alphabet.windows(2).any(|p|p[0]>=p[1]) {
        return Err(bad("alphabet requires 1..65535 ascending unique scalars"));
    }Ok(alphabet)
}
fn read_bounds(bytes:&[u8],length:usize)->io::Result<HashMap<(usize,char),u64>> {
    let text=std::str::from_utf8(bytes).map_err(|_|bad("bounds require UTF-8"))?;
    let mut result=HashMap::new();
    for line in text.lines() {
        if line.trim().is_empty()||line.trim_start().starts_with('#') {continue;}
        let f:Vec<_>=line.split('\t').collect();if f.len()!=3 {return Err(bad("bounds need position TAB scalar TAB upper"));}
        let p:usize=f[0].trim().parse().map_err(|_|bad("invalid bound position"))?;
        let scalar:u32=f[1].trim().parse().map_err(|_|bad("invalid bound scalar"))?;
        let c=char::from_u32(scalar).ok_or_else(||bad("invalid bound Unicode scalar"))?;
        let upper:u64=f[2].trim().parse().map_err(|_|bad("invalid bound upper"))?;
        if p>=length||result.insert((p,c),upper).is_some(){return Err(bad("out-of-range or duplicate bound"));}
    }Ok(result)
}

#[derive(Clone,Copy,Debug)] struct Word {data:[u16;WIDTH],len:usize}
impl Word {
    fn from_ids(ids:&[u16])->Self {assert!(ids.len()<=WIDTH);let mut w=Self{data:[0;WIDTH],len:ids.len()};w.data[..ids.len()].copy_from_slice(ids);w}
    fn packed(&self)->u128 {assert!(self.len<=8);self.data[..self.len].iter().enumerate().fold(0,|v,(i,&c)|v|((c as u128)<<(i*16)))}
}
#[derive(Clone,Copy)] struct Config {length:usize,cursor:u64,end_cursor:Option<u64>,max_paths:u64,max_survivors:usize,seconds:f64,count_only:bool}
struct Survivor {key:u128,path_cursor:u64,upper:u64}
struct Stream {
    alphabet:Vec<char>,config:Config,bounds:Vec<Vec<u64>>,terminal_s:Option<u16>,excluded:Vec<bool>,
    seen:HashSet<u128>,survivors:Vec<Survivor>,start:Instant,stopped:Option<&'static str>,
    scanned:u64,replayed:u64,new_by_depth:[u64;3],length_pruned:u64,
    final_emissions:u64,canonical_rejected:u64,xz_rejected:u64,bound_rejected:u64,passed:u64,duplicates:u64,
}
impl Stream {
    fn new(alphabet:Vec<char>,config:Config,table:&HashMap<(usize,char),u64>)->Self {
        let bounds=(0..config.length).map(|p|alphabet.iter().map(|&c|*table.get(&(p,c)).unwrap_or(&u64::MAX)).collect()).collect();
        let terminal_s=alphabet.iter().position(|&c|c=='s').map(|i|i as u16);
        let excluded=alphabet.iter().map(|&c|c=='x'||c=='z').collect();
        Self{alphabet,config,bounds,terminal_s,excluded,seen:HashSet::new(),survivors:Vec::new(),start:Instant::now(),stopped:None,
            scanned:0,replayed:0,new_by_depth:[0;3],length_pruned:0,final_emissions:0,canonical_rejected:0,xz_rejected:0,bound_rejected:0,passed:0,duplicates:0}
    }
    fn next_cursor(&self)->u64 {self.scanned.max(self.config.cursor)}
    fn emit(&mut self,w:Word,ordinal:u64) {
        if w.len!=self.config.length {return;}
        self.final_emissions+=1;
        if self.config.length==8&&Some(w.data[w.len-1])==self.terminal_s {self.canonical_rejected+=1;return;}
        if w.data[..w.len].iter().any(|&c|self.excluded[c as usize]) {self.xz_rejected+=1;return;}
        let upper=w.data[..w.len].iter().enumerate().map(|(p,&c)|self.bounds[p][c as usize]).min().unwrap();
        if upper<=CUTOFF {self.bound_rejected+=1;return;}
        self.passed+=1;
        let key=w.packed();
        if !self.seen.insert(key) {self.duplicates+=1;return;}
        if !self.config.count_only {self.survivors.push(Survivor{key,path_cursor:ordinal,upper});}
        if self.seen.len()>=self.config.max_survivors {self.stopped=Some("survivor_limit");}
    }
    fn visit(&mut self,w:Word,depth:usize) {
        if self.stopped.is_some(){return;}
        if w.len.abs_diff(self.config.length)>2-depth {self.length_pruned+=1;return;}
        if self.scanned%256==0&&self.start.elapsed().as_secs_f64()>=self.config.seconds {self.stopped=Some("time_limit");return;}
        let ordinal=self.scanned;
        if self.config.end_cursor.is_some_and(|end|ordinal>=end) {self.stopped=Some("end_cursor");return;}
        if ordinal<self.config.cursor {self.scanned+=1;self.replayed+=1;}
        else {
            if self.new_by_depth.iter().sum::<u64>()>=self.config.max_paths {self.stopped=Some("path_limit");return;}
            self.scanned+=1;self.new_by_depth[depth]+=1;self.emit(w,ordinal);
            if self.stopped.is_some(){return;}
        }
        if depth==2{return;}
        let remaining=1-depth;
        if w.len>0&&(w.len-1).abs_diff(self.config.length)<=remaining {
            for i in 0..w.len {let mut q=w;q.data.copy_within(i+1..w.len,i);q.len-=1;
                self.visit(q,depth+1);if self.stopped.is_some(){return;}}
        }else{self.length_pruned+=w.len as u64;}
        if w.len.abs_diff(self.config.length)<=remaining {
            for i in 0..w.len {for c in 0..self.alphabet.len(){if c as u16==w.data[i]{continue;}
                let mut q=w;q.data[i]=c as u16;self.visit(q,depth+1);if self.stopped.is_some(){return;}
            }}
            for i in 0..w.len.saturating_sub(1){if w.data[i]==w.data[i+1]{continue;}
                let mut q=w;q.data.swap(i,i+1);self.visit(q,depth+1);if self.stopped.is_some(){return;}}
        }else{
            self.length_pruned+=(w.len*(self.alphabet.len()-1)) as u64;
            self.length_pruned+=(0..w.len.saturating_sub(1)).filter(|&i|w.data[i]!=w.data[i+1]).count() as u64;
        }
        if w.len<WIDTH&&(w.len+1).abs_diff(self.config.length)<=remaining {
            for i in 0..=w.len {for c in 0..self.alphabet.len(){let mut q=w;q.data.copy_within(i..w.len,i+1);q.data[i]=c as u16;q.len+=1;
                self.visit(q,depth+1);if self.stopped.is_some(){return;}
            }}
        }else{self.length_pruned+=((w.len+1)*self.alphabet.len()) as u64;}
    }
    fn decode(&self,key:u128)->String {(0..self.config.length).map(|i|self.alphabet[((key>>(16*i))&65535) as usize]).collect()}
}

#[cfg(windows)] fn peak_working_set()->Option<usize> {
    #[repr(C)] struct Counters{cb:u32,faults:u32,peak:usize,working:usize,qpp:usize,qp:usize,qpnp:usize,qnp:usize,pf:usize,ppf:usize}
    #[link(name="psapi")] unsafe extern "system"{fn GetProcessMemoryInfo(p:*mut std::ffi::c_void,c:*mut Counters,n:u32)->i32;}
    let mut c=Counters{cb:std::mem::size_of::<Counters>() as u32,faults:0,peak:0,working:0,qpp:0,qp:0,qpnp:0,qnp:0,pf:0,ppf:0};
    if unsafe{GetProcessMemoryInfo(-1isize as *mut _,&mut c,std::mem::size_of::<Counters>() as u32)}!=0{Some(c.peak)}else{None}
}
#[cfg(not(windows))] fn peak_working_set()->Option<usize>{None}

fn main()->io::Result<()> {
    let began=Instant::now();let mut args=std::env::args().skip(1);let mut values=HashMap::new();
    while let Some(key)=args.next(){
        if key=="--count-only" {if values.insert(key,"true".to_owned()).is_some(){return Err(bad("duplicate option"));}continue;}
        if !["--target-hex","--alphabet","--character-bounds","--core-length","--cursor","--end-cursor","--max-paths","--max-survivors","--seconds"].contains(&key.as_str()){return Err(bad("unknown option"));}
        let val=args.next().ok_or_else(||bad("missing option value"))?;
        if values.insert(key,val).is_some(){return Err(bad("duplicate option"));}
    }
    let value=|k:&str,d:&str|values.get(k).map(String::as_str).unwrap_or(d).to_owned();
    let integer=|k:&str,d:&str|value(k,d).parse::<u64>().map_err(|_|bad("invalid integer option"));
    let config=Config{length:integer("--core-length","0")? as usize,cursor:integer("--cursor","0")?,
        end_cursor:if values.contains_key("--end-cursor"){Some(integer("--end-cursor","0")?)}else{None},
        max_paths:integer("--max-paths","5000000")?,max_survivors:integer("--max-survivors","2000")? as usize,
        seconds:value("--seconds","5").parse().map_err(|_|bad("invalid seconds"))?,count_only:values.contains_key("--count-only")};
    if !(config.length==7||config.length==8)||config.max_paths==0||config.max_survivors==0||config.max_survivors>if config.count_only{2_000_000}else{100000}
        ||config.end_cursor.is_some_and(|end|end<config.cursor)||!config.seconds.is_finite()||!(0.<config.seconds&&config.seconds<=30.){return Err(bad("invalid bounded controls"));}
    let target=unhex(&value("--target-hex",""))?;let alphabet=read_alphabet(&value("--alphabet",""))?;
    let bounds_bytes=fs::read(value("--character-bounds",""))?;let table=read_bounds(&bounds_bytes,config.length)?;
    let ids=target.chars().map(|c|alphabet.binary_search(&c).map(|i|i as u16).map_err(|_|bad("target outside full alphabet"))).collect::<Result<Vec<_>,_>>()?;
    if ids.len()>10||ids.len().abs_diff(config.length)>2{return Err(bad("unreachable target length"));}
    let loading=began.elapsed().as_secs_f64();let mut stream=Stream::new(alphabet,config,&table);stream.visit(Word::from_ids(&ids),0);
    if stream.stopped.is_none()&&stream.scanned<config.cursor{return Err(bad("cursor exceeds entire deterministic traversal"));}
    let generation=stream.start.elapsed().as_secs_f64();
    let survivors=stream.survivors.iter().map(|v|{let core=stream.decode(v.key);let raw=if config.length==7{format!("{core}s")}else{core.clone()};
        let upper=if v.upper==u64::MAX{"null".into()}else{v.upper.to_string()};
        format!("{{\"core_hex\":\"{}\",\"raw_hex\":\"{}\",\"path_cursor\":{},\"position_upper_bound\":{upper}}}",hex(&core),hex(&raw),v.path_cursor)
    }).collect::<Vec<_>>().join(",");
    let stop=stream.stopped.map(|s|format!("\"{s}\"")).unwrap_or_else(||"null".into());
    let peak=peak_working_set().map(|v|v.to_string()).unwrap_or_else(||"null".into());
    let end=config.end_cursor.map(|n|n.to_string()).unwrap_or_else(||"null".into());
    println!("{{\"engine_version\":\"{VERSION}\",\"count_only\":{},\"target_hex\":\"{}\",\"target_length\":{},\"core_length\":{},\"raw_length\":8,\"edit_budget\":2,\"excluded_final_characters\":\"xz\",\"fixed_residual_cutoff\":79,\"character_bound_entries\":{},\"alphabet_hex\":\"{}\",\"alphabet_size\":{},\"start_cursor\":{},\"end_cursor_limit\":{end},\"next_cursor\":{},\"complete\":{},\"stop_reason\":{stop},\"replayed_paths\":{},\"new_paths\":{},\"new_paths_by_depth\":[{},{},{}],\"traversal_length_pruned_paths\":{},\"final_length_emissions\":{},\"canonical_rejected\":{},\"xz_rejected\":{},\"bound_rejected\":{},\"passed_filter_emissions\":{},\"duplicate_survivor_emissions\":{},\"survivor_count\":{},\"max_paths\":{},\"max_survivors\":{},\"seconds_limit\":{},\"loading_seconds\":{loading:.9},\"generation_seconds\":{generation:.9},\"elapsed_seconds\":{:.9},\"peak_working_set_bytes\":{peak},\"cursor_scope\":\"Deterministic length-feasible preorder edit-path nodes; persist all survivors before committing next_cursor. Count-only results must never advance scored-search checkpoints.\",\"dedup_scope\":\"Within this chunk only; caller deduplicates across chunks and anchors.\",\"survivors\":[{survivors}]}}",
        config.count_only,hex(&target),ids.len(),config.length,table.len(),hex(&stream.alphabet.iter().collect::<String>()),stream.alphabet.len(),config.cursor,stream.next_cursor(),stream.stopped.is_none(),stream.replayed,stream.new_by_depth.iter().sum::<u64>(),stream.new_by_depth[0],stream.new_by_depth[1],stream.new_by_depth[2],stream.length_pruned,stream.final_emissions,stream.canonical_rejected,stream.xz_rejected,stream.bound_rejected,stream.passed,stream.duplicates,stream.seen.len(),config.max_paths,config.max_survivors,config.seconds,began.elapsed().as_secs_f64());
    Ok(())
}

#[cfg(test)] mod tests {
    use super::*;
    fn config(length:usize)->Config{Config{length,cursor:0,end_cursor:None,max_paths:u64::MAX,max_survivors:100000,seconds:30.,count_only:false}}
    fn oracle(a:&[u16],b:&[u16])->usize {
        let inf=a.len()+b.len();let mut d=vec![vec![0;b.len()+2];a.len()+2];d[0][0]=inf;
        for i in 0..=a.len(){d[i+1][0]=inf;d[i+1][1]=i;}for j in 0..=b.len(){d[0][j+1]=inf;d[1][j+1]=j;}
        let mut last=HashMap::new();for i in 1..=a.len(){let mut column=0;for j in 1..=b.len(){let old=*last.get(&b[j-1]).unwrap_or(&0);let oc=column;
            let cost=if a[i-1]==b[j-1]{column=j;0}else{1};d[i+1][j+1]=(d[i][j]+cost).min(d[i+1][j]+1).min(d[i][j+1]+1).min(d[old][oc]+i-old-1+1+j-oc-1);
        }last.insert(a[i-1],i);}d[a.len()+1][b.len()+1]
    }
    fn words(size:usize,length:usize)->Vec<Word>{let mut out=vec![Word::from_ids(&[])];for _ in 0..length{out=out.into_iter().flat_map(|w|(0..size).map(move|c|{let mut q=w;q.data[q.len]=c as u16;q.len+=1;q})).collect();}out}
    #[test] fn complete_filters_match_oracle() {
        for alphabet in [vec!['a','b','s'],vec!['a','x','z']] {for length in [7,8] {for n in length-2..=length+2 {
            let ids:Vec<_>=(0..n).map(|i|(i%3) as u16).collect();let table=HashMap::from([((1,'b'),79),((3,'a'),80)]);
            let mut s=Stream::new(alphabet.clone(),config(length),&table);s.visit(Word::from_ids(&ids),0);assert!(s.stopped.is_none());
            let expected:HashSet<_>=words(3,length).into_iter().filter(|w|{
                let chars:Vec<_>=w.data[..length].iter().map(|&i|alphabet[i as usize]).collect();
                !(length==8&&chars[7]=='s')&&!chars.iter().any(|&c|c=='x'||c=='z')
                    &&chars.iter().enumerate().all(|(p,&c)|*table.get(&(p,c)).unwrap_or(&u64::MAX)>79)&&oracle(&ids,&w.data[..length])<=2
            }).map(|w|w.packed()).collect();assert_eq!(s.seen,expected);
        }}}
    }
    #[test] fn chunk_union_matches_complete_and_cursor_is_monotone() {
        let alphabet=vec!['a','b','s'];let ids=[0,0,1,0,1,0,0];let table=HashMap::from([((2,'s'),79)]);
        let mut whole=Stream::new(alphabet.clone(),config(7),&table);whole.visit(Word::from_ids(&ids),0);
        for (paths,limit) in [(17,100000),(u64::MAX,11),(31,7)]{
            let mut cursor=0;let mut union=HashSet::new();let mut new=0;let mut chunks=0;
            loop{let mut c=config(7);c.cursor=cursor;c.max_paths=paths;c.max_survivors=limit;
                let mut part=Stream::new(alphabet.clone(),c,&table);part.visit(Word::from_ids(&ids),0);
                assert!(part.next_cursor()>=cursor);assert!(part.survivors.iter().all(|s|s.path_cursor>=cursor&&s.path_cursor<part.next_cursor()));
                new+=part.new_by_depth.iter().sum::<u64>();let next=part.next_cursor();let complete=part.stopped.is_none();union.extend(part.seen);chunks+=1;
                cursor=next;if complete{break;}assert!(chunks<10000);
            }assert_eq!(union,whole.seen);assert_eq!(cursor,whole.scanned);assert_eq!(new,whole.scanned);
        }
    }
    #[test] fn target_excluded_letters_can_be_repaired() {
        let mut s=Stream::new(vec!['a','x','z'],config(7),&HashMap::new());s.visit(Word::from_ids(&[0,0,0,0,0,1,2]),0);
        assert!(s.seen.contains(&Word::from_ids(&[0;7]).packed()));
        let mut t=Stream::new(vec!['a','x','z'],config(7),&HashMap::new());t.visit(Word::from_ids(&[0,0,0,0,0,0,0,1,2]),0);
        assert!(t.seen.contains(&Word::from_ids(&[0;7]).packed()));
    }
    #[test] fn bounds_reject_only_final_cores() {
        let table=HashMap::from([((0,'b'),79)]);let mut s=Stream::new(vec!['a','b'],config(7),&table);
        s.visit(Word::from_ids(&[1,0,0,0,0,0,0]),0);assert!(s.seen.contains(&Word::from_ids(&[0;7]).packed()));
        assert!(s.seen.iter().all(|&k|(k&65535)==0));
    }
    #[test] fn zero_progress_timeout_does_not_advance_cursor() {
        let mut c=config(7);c.cursor=100;c.seconds=1e-12;let mut s=Stream::new(vec!['a','b','s'],c,&HashMap::new());
        s.start=Instant::now()-std::time::Duration::from_secs(1);
        s.visit(Word::from_ids(&[0;7]),0);assert_eq!(s.stopped,Some("time_limit"));assert_eq!(s.next_cursor(),100);assert!(s.survivors.is_empty());
    }
    #[test] fn count_only_matches_streaming_counts_without_output() {
        let alphabet=vec!['a','b','s'];let ids=Word::from_ids(&[0,0,1,0,1,0,0]);
        let mut full=Stream::new(alphabet.clone(),config(7),&HashMap::new());full.visit(ids,0);
        let mut c=config(7);c.count_only=true;let mut counts=Stream::new(alphabet,c,&HashMap::new());counts.visit(ids,0);
        assert_eq!(full.seen,counts.seen);assert_eq!(full.scanned,counts.scanned);assert_eq!(full.passed,counts.passed);
        assert_eq!(full.duplicates,counts.duplicates);assert!(counts.survivors.is_empty());assert!(counts.stopped.is_none());
    }
    #[test] fn explicit_end_cursor_replays_identical_interval() {
        let ids=Word::from_ids(&[0,0,1,0,1,0,0]);let alphabet=vec!['a','b','s'];
        let mut c=config(7);c.max_survivors=7;let mut first=Stream::new(alphabet.clone(),c,&HashMap::new());first.visit(ids,0);
        let mut c=config(7);c.end_cursor=Some(first.next_cursor());let mut replay=Stream::new(alphabet.clone(),c,&HashMap::new());replay.visit(ids,0);
        assert_eq!(replay.next_cursor(),first.next_cursor());assert_eq!(replay.survivors.iter().map(|s|(s.key,s.path_cursor)).collect::<Vec<_>>(),first.survivors.iter().map(|s|(s.key,s.path_cursor)).collect::<Vec<_>>());
        assert_eq!(replay.stopped,Some("end_cursor"));
        let mut c=config(7);c.cursor=5;c.end_cursor=Some(10);let mut narrow=Stream::new(alphabet,c,&HashMap::new());narrow.visit(ids,0);
        assert_eq!(narrow.next_cursor(),10);assert_eq!(narrow.replayed,5);assert_eq!(narrow.new_by_depth.iter().sum::<u64>(),5);
    }
    #[test] fn bound_parser_rejects_ambiguity() {
        assert_eq!(read_bounds(b"0\t97\t79\n",7).unwrap()[&(0,'a')],79);
        for b in [b"0\t97\t79\n0\t97\t80".as_slice(),b"7\t97\t79",b"0\t55296\t80",b"a\t97\t2",b"0\t97\t-1"]{assert!(read_bounds(b,7).is_err());}
    }
}
