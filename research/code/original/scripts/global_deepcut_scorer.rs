//! Exact on-demand unrestricted Damerau scorer over normalized target strings.
//!
//! No candidate strings or typo variants are generated. The Python caller owns
//! normalization, raw-input length limits, prompt memberships and persistence.
//! Binary file: b"KRDCI001", u32LE count, then u16LE UTF-8 byte length + bytes
//! for each target. Target IDs are zero-based record ordinals.
//! Persistent stdin: query_id<TAB>budget<TAB>normalized_core_utf8_hex\n
//! budget is 0, 1 or 2. Output is one readiness JSON line, then query JSON lines.
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::time::Instant;

const MAGIC: &[u8; 8] = b"KRDCI001";

fn bad(message: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, message) }

fn unhex(s: &str) -> Result<Vec<u32>, String> {
    if s.len() % 2 != 0 { return Err("odd hexadecimal length".into()); }
    let bytes = s.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len()/2);
    fn digit(x:u8)->Option<u8> { match x {
        b'0'..=b'9'=>Some(x-b'0'), b'a'..=b'f'=>Some(x-b'a'+10),
        b'A'..=b'F'=>Some(x-b'A'+10), _=>None,
    }}
    for pair in bytes.chunks_exact(2) {
        decoded.push(digit(pair[0]).ok_or("invalid hexadecimal digit")? * 16
                     + digit(pair[1]).ok_or("invalid hexadecimal digit")?);
    }
    let text=std::str::from_utf8(&decoded).map_err(|_| "invalid UTF-8")?;
    let chars:Vec<u32>=text.chars().map(|c|c as u32).collect();
    if chars.len()>4096 {return Err("normalized query exceeds native 4096-codepoint safety limit".into());}
    Ok(chars)
}

// A colliding signature can retain an impossible candidate, never reject a
// valid one: a missing signature bit proves the actual symbol is absent.
fn symbol_bit(c:u32)->u64 { 1u64 << ((c as u64).wrapping_mul(0x9e3779b185ebca87) >> 58) }
fn signature(chars:&[u32])->u64 {chars.iter().fold(0,|mask,&c|mask|symbol_bit(c))}
fn absence_exceeds(chars:&[u32], other:u64, budget:u8)->bool {
    let mut missing=0;
    for &c in chars {if other & symbol_bit(c)==0 {
        missing+=1;
        if missing>budget as usize {return true;}
    }}
    false
}

struct Target { id:u32, offset:usize, length:usize, signature:u64 }
struct Index { chars:Vec<u32>, buckets:BTreeMap<usize,Vec<Target>>, count:u32 }

impl Index {
    fn from_reader<R:Read>(reader:&mut R)->io::Result<Self> {
        let mut magic=[0u8;8]; reader.read_exact(&mut magic)?;
        if &magic!=MAGIC {return Err(bad("wrong normalized-target file magic"));}
        let mut four=[0u8;4];reader.read_exact(&mut four)?;
        let count=u32::from_le_bytes(four);
        let mut index=Self {chars:Vec::new(),buckets:BTreeMap::new(),count};
        let mut buffer=Vec::new();
        for id in 0..count {
            let mut two=[0u8;2];reader.read_exact(&mut two)?;
            let bytes=u16::from_le_bytes(two) as usize;
            buffer.resize(bytes,0);reader.read_exact(&mut buffer)?;
            let text=std::str::from_utf8(&buffer).map_err(|_|bad("target is not valid UTF-8"))?;
            let offset=index.chars.len();
            index.chars.extend(text.chars().map(|c|c as u32));
            let chars=&index.chars[offset..];
            let length=chars.len();
            index.buckets.entry(length).or_default().push(Target{id,offset,length,signature:signature(chars)});
        }
        let mut extra=[0u8;1];
        if reader.read(&mut extra)?!=0 {return Err(bad("trailing data after declared target records"));}
        Ok(index)
    }
    fn load(path:&Path)->io::Result<Self> {
        Self::from_reader(&mut BufReader::new(File::open(path)?))
    }
    fn estimated_payload_bytes(&self)->usize {
        self.chars.capacity()*std::mem::size_of::<u32>()
            + self.buckets.values().map(|v|v.capacity()*std::mem::size_of::<Target>()).sum::<usize>()
    }
    fn query(&self, core:&[u32], budget:u8)->QueryResult {
        assert!(budget<=2);
        let start=Instant::now();
        let mut result=QueryResult{hits:Vec::new(),eligible:0,absence_pruned:0,distance_evaluations:0,seconds:0.0};
        let mask=signature(core);
        let mut scratch=DistanceScratch::new();
        let minimum=core.len().saturating_sub(budget as usize);
        let maximum=core.len()+budget as usize;
        for (_,targets) in self.buckets.range(minimum..=maximum) {
            result.eligible+=targets.len();
            for target in targets {
                let chars=&self.chars[target.offset..target.offset+target.length];
                if absence_exceeds(core,target.signature,budget) || absence_exceeds(chars,mask,budget) {
                    result.absence_pruned+=1;continue;
                }
                result.distance_evaluations+=1;
                if scratch.distance(core,chars,budget)<=budget {result.hits.push(target.id);}
            }
        }
        result.hits.sort_unstable();
        result.seconds=start.elapsed().as_secs_f64();
        result
    }
}

struct QueryResult {hits:Vec<u32>,eligible:usize,absence_pruned:usize,distance_evaluations:usize,seconds:f64}
struct DistanceScratch {matrix:Vec<u8>,last_rows:Vec<usize>}
impl DistanceScratch {
    fn new()->Self {Self{matrix:Vec::new(),last_rows:Vec::new()}}
    fn distance(&mut self,a:&[u32],b:&[u32],limit:u8)->u8 {
        let far=limit+1;
        if a.len().abs_diff(b.len())>limit as usize {return far;}
        if a==b {return 0;}
        if limit==0 {return 1;}
        let stride=b.len()+2;
        self.matrix.resize((a.len()+2)*stride,far);self.matrix.fill(far);
        self.last_rows.resize(b.len(),0);self.last_rows.fill(0);
        for i in 0..=a.len() {self.matrix[(i+1)*stride+1]=i.min(far as usize) as u8;}
        for j in 0..=b.len() {self.matrix[stride+j+1]=j.min(far as usize) as u8;}
        for i in 1..=a.len() {
            let mut last_column=0;
            for j in 1..=b.len() {
                // One last-row cell per target POSITION replaces a hash map.
                // Equal symbols' cells receive the same row value; update each
                // after reading it so current-row occurrences never leak in.
                let prior_row=self.last_rows[j-1];
                let prior_column=last_column;
                let cost=if a[i-1]==b[j-1] {
                    last_column=j;self.last_rows[j-1]=i;0
                } else {1};
                let transposition=if prior_row>0 && prior_column>0 {
                    (self.matrix[prior_row*stride+prior_column] as usize
                     + i-prior_row-1 + 1 + j-prior_column-1).min(far as usize) as u8
                } else {far};
                self.matrix[(i+1)*stride+j+1]=(self.matrix[i*stride+j]+cost)
                    .min(self.matrix[(i+1)*stride+j]+1)
                    .min(self.matrix[i*stride+j+1]+1)
                    .min(transposition).min(far);
            }
        }
        self.matrix[(a.len()+1)*stride+b.len()+1]
    }
}

fn json_string(text:&str)->String {
    let mut out=String::from("\"");
    for c in text.chars() {match c {
        '"'=>out.push_str("\\\""),'\\'=>out.push_str("\\\\"),
        '\n'=>out.push_str("\\n"),'\r'=>out.push_str("\\r"),'\t'=>out.push_str("\\t"),
        c if c<' '=>out.push_str(&format!("\\u{:04x}",c as u32)),c=>out.push(c),
    }}
    out.push('"');out
}

fn parse_query(line:&str)->Result<(u64,u8,Vec<u32>),String> {
    let fields:Vec<_>=line.split('\t').collect();
    if fields.len()!=3 {return Err("expected query_id, budget, core_hex separated by tabs".into());}
    let id=fields[0].parse().map_err(|_|"query_id must be an unsigned integer")?;
    let budget:u8=fields[1].parse().map_err(|_|"budget must be 0, 1 or 2")?;
    if budget>2 {return Err("budget must be 0, 1 or 2".into());}
    Ok((id,budget,unhex(fields[2])?))
}

fn main()->io::Result<()> {
    let args:Vec<String>=std::env::args().collect();
    if args.len()!=3 || args[1]!="--targets" {
        eprintln!("Usage: global_deepcut_scorer --targets targets.bin");
        std::process::exit(2);
    }
    let started=Instant::now();
    let index=Index::load(Path::new(&args[2]))?;
    let mut out=BufWriter::new(io::stdout().lock());
    writeln!(out,"{{\"ready\":true,\"target_count\":{},\"normalized_codepoints\":{},\"length_buckets\":{},\"load_seconds\":{:.9},\"estimated_index_payload_bytes\":{}}}",
        index.count,index.chars.len(),index.buckets.len(),started.elapsed().as_secs_f64(),index.estimated_payload_bytes())?;
    out.flush()?;
    for line in io::stdin().lock().lines() {
        let line=line?;
        let line=line.trim_end_matches('\r');
        if line=="QUIT" {break;}
        match parse_query(line) {
            Err(error)=>writeln!(out,"{{\"error\":{}}}",json_string(&error))?,
            Ok((id,budget,core))=>{
                let result=index.query(&core,budget);
                write!(out,"{{\"query_id\":{},\"target_ids\":[",id)?;
                for (position,tid) in result.hits.iter().enumerate() {
                    if position>0 {write!(out,",")?;} write!(out,"{tid}")?;
                }
                writeln!(out,"],\"stats\":{{\"normalized_length\":{},\"budget\":{},\"eligible_targets\":{},\"absence_pruned\":{},\"distance_evaluations\":{},\"matched_targets\":{},\"elapsed_seconds\":{:.9}}}}}",
                    core.len(),budget,result.eligible,result.absence_pruned,result.distance_evaluations,result.hits.len(),result.seconds)?;
            }
        }
        out.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap,HashSet,VecDeque};
    fn chars(s:&str)->Vec<u32>{s.chars().map(|c|c as u32).collect()}
    // Independent unbounded scalar matrix with actual character-keyed map.
    fn reference(a:&[u32],b:&[u32])->usize {
        let infinity=a.len()+b.len()+1;
        let mut d=vec![vec![0;b.len()+2];a.len()+2];d[0][0]=infinity;
        for i in 0..=a.len(){d[i+1][0]=infinity;d[i+1][1]=i;}
        for j in 0..=b.len(){d[0][j+1]=infinity;d[1][j+1]=j;}
        let mut last=HashMap::new();
        for i in 1..=a.len(){let mut col=0;for j in 1..=b.len(){
            let row=*last.get(&b[j-1]).unwrap_or(&0);let old_col=col;
            let cost=if a[i-1]==b[j-1]{col=j;0}else{1};
            d[i+1][j+1]=(d[i][j]+cost).min(d[i+1][j]+1).min(d[i][j+1]+1)
                .min(d[row][old_col]+i-row-1+1+j-old_col-1);
        }last.insert(a[i-1],i);}
        d[a.len()+1][b.len()+1]
    }
    fn words(alphabet:&[u32],length:usize)->Vec<Vec<u32>> {
        let mut all=vec![Vec::new()];let mut frontier=vec![Vec::new()];
        for _ in 0..length {let mut next=Vec::new();for p in frontier {for &c in alphabet {
            let mut q=p.clone();q.push(c);next.push(q);
        }}all.extend(next.clone());frontier=next;}all
    }
    fn make_index(strings:&[String])->Index {
        let mut bytes=MAGIC.to_vec();bytes.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        for s in strings {bytes.extend_from_slice(&(s.len() as u16).to_le_bytes());bytes.extend_from_slice(s.as_bytes());}
        Index::from_reader(&mut bytes.as_slice()).unwrap()
    }
    #[test]fn unrestricted_and_unicode_regressions(){
        let mut d=DistanceScratch::new();
        for (a,b,expected) in [("CA","ABC",2),("aabb","abab",1),("abca","baac",2),
                ("barndie","barelie",2),("é猫","猫é",1),("i\u{307}","i",1),("","ab",2)] {
            assert_eq!(reference(&chars(a),&chars(b)),expected);
            assert_eq!(d.distance(&chars(a),&chars(b),2),expected as u8);
        }
    }
    #[test]fn exhaustive_distance_matches_reference(){
        let all=words(&chars("abc"),4);let mut d=DistanceScratch::new();
        for a in &all {for b in &all {let expected=reference(a,b);for limit in 0..=2 {
            assert_eq!(d.distance(a,b,limit) as usize,expected.min(limit as usize+1),"{a:?} {b:?} k{limit}");
        }}}
    }
    #[test]fn independent_edit_graph_radius_two(){
        let alphabet=chars("ab");let starts=words(&alphabet,3);let mut d=DistanceScratch::new();
        for start in starts {
            let mut distances=HashMap::from([(start.clone(),0usize)]);
            let mut queue=VecDeque::from([start.clone()]);
            while let Some(s)=queue.pop_front(){let steps=distances[&s];if steps==2{continue;}
                let mut next=HashSet::new();
                for pos in 0..s.len(){let mut v=s.clone();v.remove(pos);next.insert(v);
                    for &c in &alphabet {let mut v=s.clone();v[pos]=c;next.insert(v);}
                }
                for pos in 0..=s.len(){for &c in &alphabet{let mut v=s.clone();v.insert(pos,c);next.insert(v);}}
                for pos in 1..s.len(){let mut v=s.clone();v.swap(pos-1,pos);next.insert(v);}
                for v in next {if !distances.contains_key(&v){distances.insert(v.clone(),steps+1);queue.push_back(v);}}
            }
            for target in words(&alphabet,5){
                let expected=distances.get(&target).copied().unwrap_or(3);
                assert_eq!(d.distance(&start,&target,2) as usize,expected);
            }
        }
    }
    #[test]fn length_buckets_and_absence_filter_preserve_all_hits(){
        let strings:Vec<String>=words(&chars("abé"),4).into_iter()
            .map(|v|v.into_iter().map(|c|char::from_u32(c).unwrap()).collect()).collect();
        let index=make_index(&strings);
        for query in words(&chars("abé猫"),3){for budget in 0..=2 {
            let result=index.query(&query,budget);
            let expected:Vec<u32>=strings.iter().enumerate().filter(|(_,s)|reference(&query,&chars(s))<=budget as usize)
                .map(|(id,_)|id as u32).collect();
            assert_eq!(result.hits,expected);
            assert_eq!(result.eligible,result.absence_pruned+result.distance_evaluations);
        }}
    }
    #[test]fn all_target_lengths_and_ordinal_ids(){
        let strings=vec!["".into(),"é猫".into(),"abcdefghijklmnop".into(),"abc".into(),"abc".into()];
        let index=make_index(&strings);
        assert_eq!(index.query(&chars("abcdefghijklmnop"),0).hits,vec![2]);
        assert_eq!(index.query(&chars("abc"),0).hits,vec![3,4]);
        assert_eq!(index.query(&[],0).hits,vec![0]);
    }
    #[test]fn protocol_validation(){
        assert_eq!(parse_query("5\t2\t4341").unwrap(),(5,2,chars("CA")));
        assert_eq!(parse_query("9\t0\t").unwrap(),(9,0,Vec::new()));
        for value in ["x\t2\t61","3\t3\t61","3\t2\txx","3\t2\tff","3\t2\t1","4\t1"] {
            assert!(parse_query(value).is_err());
        }
        let mut invalid=MAGIC.to_vec();invalid.extend_from_slice(&0u32.to_le_bytes());invalid.push(0);
        assert!(Index::from_reader(&mut invalid.as_slice()).is_err());
        assert!(Index::from_reader(&mut b"notmagic".as_slice()).is_err());
    }
}
