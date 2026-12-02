//! Bounded, in-memory radius-two generation around one normalized anchor.
//! Sequential primitive edits implement unrestricted Damerau distance. This
//! program measures generation only; the caller scores sampled raw guesses
//! against every prompt and binds the alphabet to the full relevant index.
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs;
use std::io;
use std::time::Instant;

const VERSION: &str = "anchor-variant-benchmark-v1";
const WIDTH: usize = 12;
fn bad(s: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidInput, s) }
fn hex(s: &str) -> String { s.as_bytes().iter().map(|b| format!("{b:02x}")).collect() }
fn unhex(s: &str) -> io::Result<String> {
    if s.len() % 2 != 0 { return Err(bad("odd hexadecimal length")); }
    let bytes: Result<Vec<u8>, _> = s.as_bytes().chunks_exact(2).map(|p| {
        std::str::from_utf8(p).ok().and_then(|v| u8::from_str_radix(v,16).ok())
            .ok_or_else(|| bad("invalid hexadecimal input"))
    }).collect();
    String::from_utf8(bytes?).map_err(|_| bad("invalid UTF-8 input"))
}
fn splitmix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
    x ^ (x >> 31)
}
fn priority(key: u128, seed: u64) -> u64 {
    splitmix((key as u64) ^ splitmix((key >> 64) as u64) ^ seed)
}

#[derive(Clone, Copy, Debug)]
struct Word { chars: [u16; WIDTH], len: usize }
impl Word {
    fn from_ids(ids: &[u16]) -> Self {
        assert!(ids.len() <= WIDTH);
        let mut word = Self { chars: [0; WIDTH], len: ids.len() };
        word.chars[..ids.len()].copy_from_slice(ids); word
    }
    fn packed(&self) -> u128 {
        assert!(self.len <= 8);
        self.chars[..self.len].iter().enumerate().fold(0, |v,(i,&c)| v | ((c as u128) << (16*i)))
    }
}

struct Config {
    length: usize, seconds: f64, max_unique: usize, max_paths: u64,
    sample_size: usize, seed: u64,
}
struct Generator {
    alphabet: Vec<char>, config: Config, terminal_s: Option<u16>,
    seen: HashSet<u128>, sample: BinaryHeap<(u64,u128)>,
    start: Instant, stopped: Option<&'static str>, paths: [u64;3],
    length_pruned: u64, emissions: u64, invalid_terminal_s: u64,
}
impl Generator {
    fn new(alphabet: Vec<char>, config: Config) -> Self {
        let terminal_s = alphabet.iter().position(|&c| c=='s').map(|i| i as u16);
        Self { alphabet, config, terminal_s, seen: HashSet::new(), sample: BinaryHeap::new(),
            start: Instant::now(), stopped: None, paths: [0;3], length_pruned: 0,
            emissions: 0, invalid_terminal_s: 0 }
    }
    fn stop_check(&mut self) -> bool {
        if self.stopped.is_some() { return true; }
        if self.start.elapsed().as_secs_f64() >= self.config.seconds {
            self.stopped=Some("time_limit"); return true;
        }
        false
    }
    fn visit(&mut self, word: Word, depth: usize) {
        if self.stopped.is_some() { return; }
        let total: u64 = self.paths.iter().sum();
        if total >= self.config.max_paths { self.stopped=Some("path_limit"); return; }
        if total % 256 == 0 && self.stop_check() { return; }
        if word.len.abs_diff(self.config.length) > 2-depth { self.length_pruned+=1; return; }
        self.paths[depth]+=1;
        if word.len == self.config.length {
            if self.config.length==8 && Some(word.chars[word.len-1])==self.terminal_s {
                self.invalid_terminal_s+=1;
            } else {
                self.emissions+=1;
                let key=word.packed();
                if self.seen.insert(key) {
                    let item=(priority(key,self.config.seed),key);
                    if self.sample.len()<self.config.sample_size { self.sample.push(item); }
                    else if self.config.sample_size>0 && item<*self.sample.peek().unwrap() {
                        self.sample.pop(); self.sample.push(item);
                    }
                    if self.seen.len()>=self.config.max_unique {
                        self.stopped=Some("unique_limit"); return;
                    }
                }
            }
        }
        if depth==2 { return; }
        let remaining=1-depth;
        // Structural length pruning skips whole edit families before loops.
        if word.len>0 && (word.len-1).abs_diff(self.config.length)<=remaining {
            for i in 0..word.len {
                let mut child=word;
                child.chars.copy_within(i+1..word.len,i); child.len-=1;
                self.visit(child,depth+1); if self.stopped.is_some() { return; }
            }
        } else { self.length_pruned+=word.len as u64; }
        if word.len.abs_diff(self.config.length)<=remaining {
            for i in 0..word.len { for symbol in 0..self.alphabet.len() {
                if symbol as u16==word.chars[i] { continue; }
                let mut child=word; child.chars[i]=symbol as u16;
                self.visit(child,depth+1); if self.stopped.is_some() { return; }
            }}
            for i in 0..word.len.saturating_sub(1) {
                if word.chars[i]==word.chars[i+1] { continue; }
                let mut child=word; child.chars.swap(i,i+1);
                self.visit(child,depth+1); if self.stopped.is_some() { return; }
            }
        } else {
            self.length_pruned+=(word.len*(self.alphabet.len()-1)) as u64;
            self.length_pruned+=(0..word.len.saturating_sub(1)).filter(|&i| word.chars[i]!=word.chars[i+1]).count() as u64;
        }
        if word.len<WIDTH && (word.len+1).abs_diff(self.config.length)<=remaining {
            for i in 0..=word.len { for symbol in 0..self.alphabet.len() {
                let mut child=word;
                child.chars.copy_within(i..word.len,i+1);
                child.chars[i]=symbol as u16; child.len+=1;
                self.visit(child,depth+1); if self.stopped.is_some() { return; }
            }}
        } else { self.length_pruned+=((word.len+1)*self.alphabet.len()) as u64; }
    }
    fn decode(&self, key:u128) -> String {
        (0..self.config.length).map(|i| self.alphabet[((key>>(16*i))&65535) as usize]).collect()
    }
}

fn read_alphabet(path: &str) -> io::Result<Vec<char>> {
    let text=fs::read_to_string(path)?; let mut alphabet=Vec::new();
    for line in text.lines() {
        let mut chars=line.chars(); let c=chars.next().ok_or_else(|| bad("empty alphabet line"))?;
        if chars.next().is_some() || c.is_whitespace() || c.to_lowercase().collect::<String>()!=c.to_string() {
            return Err(bad("alphabet lines must each hold one lowercase nonspace Unicode scalar"));
        }
        alphabet.push(c);
    }
    if alphabet.is_empty() || alphabet.len()>65535 || alphabet.windows(2).any(|p|p[0]>=p[1]) {
        return Err(bad("alphabet must contain 1..65535 unique scalars in ascending order"));
    }
    Ok(alphabet)
}

#[cfg(windows)]
fn peak_working_set() -> Option<usize> {
    #[repr(C)] struct Counters {
        cb:u32, faults:u32, peak_working_set:usize, working_set:usize,
        quota_peak_paged:usize, quota_paged:usize, quota_peak_nonpaged:usize,
        quota_nonpaged:usize, pagefile:usize, peak_pagefile:usize,
    }
    #[link(name="psapi")] unsafe extern "system" {
        fn GetProcessMemoryInfo(process:*mut std::ffi::c_void, counters:*mut Counters, cb:u32)->i32;
    }
    let mut c=Counters{cb:std::mem::size_of::<Counters>() as u32,faults:0,peak_working_set:0,
        working_set:0,quota_peak_paged:0,quota_paged:0,quota_peak_nonpaged:0,quota_nonpaged:0,pagefile:0,peak_pagefile:0};
    let ok=unsafe {GetProcessMemoryInfo(-1isize as *mut _,&mut c,std::mem::size_of::<Counters>() as u32)};
    if ok!=0 {Some(c.peak_working_set)}else{None}
}
#[cfg(not(windows))]
fn peak_working_set() -> Option<usize> {None}

fn main() -> io::Result<()> {
    let began=Instant::now(); let mut args=std::env::args().skip(1); let mut values=HashMap::new();
    while let Some(key)=args.next() {
        if !["--target-hex","--alphabet","--core-length","--seconds","--max-unique","--max-paths","--sample-size","--seed"].contains(&key.as_str()) {return Err(bad("unknown argument"));}
        let value=args.next().ok_or_else(||bad("missing argument value"))?;
        if values.insert(key,value).is_some() {return Err(bad("duplicate argument"));}
    }
    let value=|key:&str,default:&str| values.get(key).map(String::as_str).unwrap_or(default).to_owned();
    let target=unhex(&value("--target-hex",""))?;
    let alphabet=read_alphabet(&value("--alphabet",""))?;
    let parsed=|key:&str,default:&str| -> io::Result<u64> {value(key,default).parse().map_err(|_|bad("invalid integer option"))};
    let config=Config{length:parsed("--core-length","0")? as usize,
        seconds:value("--seconds","5").parse().map_err(|_|bad("invalid seconds"))?,
        max_unique:parsed("--max-unique","250000")? as usize,
        max_paths:parsed("--max-paths","20000000")?,sample_size:parsed("--sample-size","128")? as usize,
        seed:parsed("--seed","0")?};
    if !(config.length==7||config.length==8) || !config.seconds.is_finite() || !(0.0<config.seconds&&config.seconds<=30.0)
        || config.max_unique==0 || config.max_unique>20_000_000 || config.max_paths==0 || config.sample_size>100000 {
        return Err(bad("invalid bounded benchmark controls"));
    }
    let ids:Vec<u16>=target.chars().map(|c| alphabet.binary_search(&c).map(|i|i as u16)
        .map_err(|_|bad("target character absent from full supplied alphabet"))).collect::<Result<_,_>>()?;
    if ids.len()>10 || ids.len().abs_diff(config.length)>2 {return Err(bad("target length is unreachable within two edits"));}
    let loading=began.elapsed().as_secs_f64();
    let mut generator=Generator::new(alphabet,config); generator.visit(Word::from_ids(&ids),0);
    let generation=generator.start.elapsed().as_secs_f64();
    let mut sample=generator.sample.clone().into_vec(); sample.sort();
    let samples=sample.iter().map(|&(p,key)| {
        let core=generator.decode(key);
        let raw=if generator.config.length==7 {format!("{core}s")}else{core.clone()};
        format!("{{\"core_hex\":\"{}\",\"raw_hex\":\"{}\",\"priority_hex\":\"{p:016x}\"}}",hex(&core),hex(&raw))
    }).collect::<Vec<_>>().join(",");
    let stop=generator.stopped.map(|s|format!("\"{s}\"")).unwrap_or_else(||"null".into());
    let peak=peak_working_set().map(|n|n.to_string()).unwrap_or_else(||"null".into());
    println!("{{\"engine_version\":\"{VERSION}\",\"target_hex\":\"{}\",\"target_length\":{},\"core_length\":{},\"raw_length\":8,\"edit_budget\":2,\"alphabet_hex\":\"{}\",\"alphabet_size\":{},\"complete\":{},\"stop_reason\":{stop},\"visited_edit_paths\":{},\"edit_paths_by_depth\":[{},{},{}],\"length_pruned_edit_paths\":{},\"eligible_emissions\":{},\"distinct_candidates\":{},\"duplicate_emissions\":{},\"invalid_terminal_s_emissions\":{},\"generation_seconds\":{generation:.9},\"loading_seconds\":{loading:.9},\"elapsed_seconds\":{:.9},\"max_unique\":{},\"max_paths\":{},\"seconds_limit\":{},\"sample_size_limit\":{},\"seed\":{},\"peak_working_set_bytes\":{peak},\"sample_method\":\"deterministic_bottom_k_splitmix64_over_unique_visited_cores\",\"sample_scope\":\"All distinct candidates only when complete; otherwise deterministic visited prefix, not a sample of the unvisited universe.\",\"samples\":[{samples}]}}",
        hex(&target),ids.len(),generator.config.length,hex(&generator.alphabet.iter().collect::<String>()),generator.alphabet.len(),generator.stopped.is_none(),
        generator.paths.iter().sum::<u64>(),generator.paths[0],generator.paths[1],generator.paths[2],generator.length_pruned,generator.emissions,generator.seen.len(),
        generator.emissions-generator.seen.len() as u64,generator.invalid_terminal_s,began.elapsed().as_secs_f64(),generator.config.max_unique,generator.config.max_paths,
        generator.config.seconds,generator.config.sample_size,generator.config.seed);
    Ok(())
}

#[cfg(test)] mod tests {
    use super::*;
    fn oracle(a:&[u16], b:&[u16]) -> usize {
        let inf=a.len()+b.len();let mut d=vec![vec![0;b.len()+2];a.len()+2];d[0][0]=inf;
        for i in 0..=a.len(){d[i+1][0]=inf;d[i+1][1]=i;}
        for j in 0..=b.len(){d[0][j+1]=inf;d[1][j+1]=j;}
        let mut last=HashMap::new();
        for i in 1..=a.len(){let mut column=0;
            for j in 1..=b.len(){let old=*last.get(&b[j-1]).unwrap_or(&0);let old_column=column;
                let cost=if a[i-1]==b[j-1]{column=j;0}else{1};
                d[i+1][j+1]=(d[i][j]+cost).min(d[i+1][j]+1).min(d[i][j+1]+1)
                    .min(d[old][old_column]+(i-old-1)+1+(j-old_column-1));
            }last.insert(a[i-1],i);
        }d[a.len()+1][b.len()+1]
    }
    fn config(length:usize)->Config {Config{length,seconds:30.,max_unique:100000,max_paths:20_000_000,sample_size:100000,seed:29}}
    fn all_words(alphabet:usize,length:usize)->Vec<Word> {
        let mut result=vec![Word::from_ids(&[])];
        for _ in 0..length {result=result.into_iter().flat_map(|w|(0..alphabet).map(move|c|{let mut q=w;q.chars[q.len]=c as u16;q.len+=1;q})).collect();}
        result
    }
    #[test] fn exhaustive_radius_two_matches_full_damerau() {
        let alphabet=vec!['a','b','s'];
        for length in [7,8] {for n in length-2..=length+2 {for pattern in 0..3 {
            let ids:Vec<u16>=(0..n).map(|i|if pattern==0 {0}else if pattern==1 {(i%3) as u16}else{((i/2)%3) as u16}).collect();
            let mut g=Generator::new(alphabet.clone(),config(length));g.visit(Word::from_ids(&ids),0);
            assert!(g.stopped.is_none());
            let expected:HashSet<u128>=all_words(3,length).into_iter().filter(|w|(length!=8||w.chars[7]!=2)&&oracle(&ids,&w.chars[..length])<=2).map(|w|w.packed()).collect();
            assert_eq!(g.seen,expected,"length={length} target={ids:?}");
            assert_eq!(g.sample.len(),expected.len());
        }}}
    }
    #[test] fn unrestricted_transpose_then_insert() {
        let ids=vec![0,0,0,0,0,0,1,2];let desired=Word::from_ids(&[0,0,0,0,0,2,0]);
        let mut g=Generator::new(vec!['a','b','c'],config(7));g.visit(Word::from_ids(&ids),0);
        assert_eq!(oracle(&ids,&desired.chars[..7]),2);assert!(g.seen.contains(&desired.packed()));
    }
    #[test] fn canonical_terminal_s_checked_only_on_emission() {
        let mut g=Generator::new(vec!['a','s'],config(7));g.visit(Word::from_ids(&[0,0,0,0,0,1,1]),0);
        assert!(g.seen.contains(&Word::from_ids(&[0,0,0,0,0,1,1]).packed()));
        let mut h=Generator::new(vec!['a','s'],config(8));h.visit(Word::from_ids(&[0,0,0,0,0,0,0,1]),0);
        assert!(!h.seen.contains(&Word::from_ids(&[0,0,0,0,0,0,0,1]).packed()));
        assert!(h.seen.contains(&Word::from_ids(&[0,0,0,0,0,0,0,0]).packed()));
    }
    #[test] fn caps_never_claim_completeness() {
        let mut c=config(7);c.max_unique=3;
        let mut g=Generator::new(vec!['a','b','s'],c);g.visit(Word::from_ids(&[0;7]),0);
        assert_eq!(g.stopped,Some("unique_limit"));assert_eq!(g.seen.len(),3);
        let mut c=config(7);c.max_paths=1;
        let mut g=Generator::new(vec!['a','b','s'],c);g.visit(Word::from_ids(&[0;7]),0);
        assert_eq!(g.stopped,Some("path_limit"));assert_eq!(g.paths.iter().sum::<u64>(),1);
        let mut c=config(7);c.seconds=1e-12;
        let mut g=Generator::new(vec!['a','b','s'],c);g.visit(Word::from_ids(&[0;7]),0);
        assert_eq!(g.stopped,Some("time_limit"));
    }
    #[test] fn sampling_is_reproducible_and_bounded() {
        let run=||{let mut c=config(7);c.sample_size=5;let mut g=Generator::new(vec!['a','b','s'],c);g.visit(Word::from_ids(&[0;7]),0);g};
        let a=run();let b=run();assert_eq!(a.sample.clone().into_sorted_vec(),b.sample.into_sorted_vec());
        assert_eq!(a.sample.len(),5);assert!(a.emissions>a.seen.len() as u64);
        let mut expected:Vec<_>=a.seen.iter().map(|&k|(priority(k,29),k)).collect();expected.sort();expected.truncate(5);
        assert_eq!(a.sample.into_sorted_vec(),expected);
    }
    #[test] fn packing_and_unicode_are_exact() {
        let alphabet=vec!['a','s','é','я'];let w=Word::from_ids(&[0,1,2,3,3,2,1,0]);
        let g=Generator::new(alphabet,config(8));assert_eq!(g.decode(w.packed()),"aséяяésa");
        assert_eq!(unhex(&hex("aséяяésa")).unwrap(),"aséяяésa");
        assert!(unhex("f").is_err());assert!(unhex("ff").is_err());
    }
}
