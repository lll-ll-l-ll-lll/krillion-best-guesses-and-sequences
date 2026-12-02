//! Exact global compact-core branch-and-bound, with integer prompt weights.
//! The finite candidate alphabet is a-z plus symbols in reachable global targets.
//! Search states stay in RAM; JSONL contains incumbents, bounds and checkpoints.
//! A numeric incumbent is a pruning threshold supplied by the caller. Its
//! feasibility must be established separately before claiming an optimum.
use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

const FAR:u8=3;
const MAX_CAP:usize=8;
fn bad(s:&str)->io::Error {io::Error::new(io::ErrorKind::InvalidData,s)}
fn u16r<R:Read>(r:&mut R)->io::Result<u16> {let mut b=[0;2];r.read_exact(&mut b)?;Ok(u16::from_le_bytes(b))}
fn u32r<R:Read>(r:&mut R)->io::Result<u32> {let mut b=[0;4];r.read_exact(&mut b)?;Ok(u32::from_le_bytes(b))}
fn end<R:Read>(r:&mut R)->io::Result<()> {let mut b=[0];if r.read(&mut b)?!=0 {Err(bad("trailing binary data"))}else{Ok(())}}
fn hex(s:&str)->String {s.as_bytes().iter().map(|b|format!("{b:02x}")).collect()}
fn unhex(s:&str)->io::Result<String> {
    if s.len()%2!=0 {return Err(bad("odd hex length"));}
    let mut bytes=Vec::new();
    for p in s.as_bytes().chunks_exact(2) {
        let t=std::str::from_utf8(p).map_err(|_|bad("bad hex"))?;
        bytes.push(u8::from_str_radix(t,16).map_err(|_|bad("bad hex"))?);
    }
    String::from_utf8(bytes).map_err(|_|bad("invalid UTF-8"))
}
fn budget(n:usize)->u8 {if n<=4 {0}else if n<=7 {1}else{2}}
fn mask_count(mask:&[u64])->usize {mask.iter().map(|w|w.count_ones() as usize).sum()}
fn mask_score(mask:&[u64],weights:&[u64])->u64 {
    let mut score=0u64;
    for (word_index,&word) in mask.iter().enumerate() {
        let mut bits=word;
        while bits!=0 {let b=bits.trailing_zeros() as usize;score+=weights[word_index*64+b];bits&=bits-1;}
    }
    score
}
fn ids(mask:&[u64])->String {
    let mut out=Vec::new();
    for (i,&word) in mask.iter().enumerate(){let mut b=word;while b!=0{out.push((i*64+b.trailing_zeros() as usize).to_string());b&=b-1;}}
    out.join(",")
}

#[derive(Clone)]
struct InputTarget {text:String, prompts:Vec<u16>}
struct Input {targets:Vec<InputTarget>,prompt_count:usize,source_target_count:usize}
fn load(target_path:&Path,membership_path:&Path,cap:usize)->io::Result<Input> {
    let mut a=BufReader::new(File::open(target_path)?);
    let mut b=BufReader::new(File::open(membership_path)?);
    let mut magic=[0;8];a.read_exact(&mut magic)?;
    if &magic!=b"KRDCI001" {return Err(bad("wrong targets magic"));}
    b.read_exact(&mut magic)?;if &magic!=b"KRDCP001" {return Err(bad("wrong memberships magic"));}
    let count=u32r(&mut a)? as usize;
    if count!=u32r(&mut b)? as usize {return Err(bad("target count mismatch"));}
    let prompt_count=u32r(&mut b)? as usize;
    if prompt_count==0 || prompt_count>65535 {return Err(bad("invalid prompt count"));}
    let mut targets=Vec::new();let mut buffer=Vec::new();
    for _ in 0..count {
        let bytes=u16r(&mut a)? as usize;buffer.resize(bytes,0);a.read_exact(&mut buffer)?;
        let text=std::str::from_utf8(&buffer).map_err(|_|bad("invalid target UTF-8"))?;
        let n=u16r(&mut b)? as usize;let mut prompts=Vec::with_capacity(n);
        for _ in 0..n {let q=u16r(&mut b)?;if q as usize>=prompt_count || prompts.last().is_some_and(|&old|old>=q) {return Err(bad("invalid prompt posting"));}prompts.push(q);}
        if text.chars().count()<=cap+budget(cap) as usize {targets.push(InputTarget{text:text.into(),prompts});}
    }
    end(&mut a)?;end(&mut b)?;
    Ok(Input{targets,prompt_count,source_target_count:count})
}

struct Target {
    chars:[u16;10],length:usize,offset:usize,post_start:usize,post_len:usize,
    signature:u64,
}
struct Search {
    alphabet:Vec<char>,targets:Vec<Target>,postings:Vec<u16>,matrix:Vec<u8>,
    minima:Vec<[u8;MAX_CAP+1]>,da:Vec<usize>,prefix:Vec<u16>,
    weights:Vec<u64>,prompt_count:usize,cap:usize,incumbent:u64,
    best_core:Option<String>,best_mask:Vec<u64>,nodes:u64,rows:u64,pruned:u64,
    start:Instant,last_progress:Instant,seconds:f64,emit:bool,
    frontier:Vec<(String,u64)>,padding:bool,child_order:Vec<u16>,equivalent_skipped:u64,
    feasible:[[i8;MAX_CAP+1];11],
    completion_allowances:[[[i8;11];MAX_CAP+1];11],
    core_length:Option<usize>,
}
impl Search {
    fn new(input:Input,cap:usize,weights:Vec<u64>,incumbent:u64,seconds:f64)->io::Result<Self> {
        if !(1..=MAX_CAP).contains(&cap) {return Err(bad("cap must be1..8"));}
        if weights.len()!=input.prompt_count {return Err(bad("wrong weight count"));}
        weights.iter().try_fold(0u64,|n,&w|n.checked_add(w)).ok_or_else(||bad("weights overflow u64"))?;
        let mut chars:BTreeSet<char>=('a'..='z').collect();
        for t in &input.targets {chars.extend(t.text.chars());}
        // The search works on already-normalized compact lowercase cores.
        // A target with a non-idempotent lowercase character would require a
        // separately specified preimage search, so fail rather than omit it.
        for &c in &chars {
            if c.is_whitespace() || c.to_lowercase().collect::<String>()!=c.to_string() {
                return Err(bad("target alphabet is not lowercase/no-whitespace"));
            }
        }
        let alphabet:Vec<char>=chars.into_iter().collect();
        if alphabet.len()>65535 {return Err(bad("alphabet exceeds u16 capacity"));}
        let map:HashMap<char,u16>=alphabet.iter().enumerate().map(|(i,&c)|(c,i as u16)).collect();
        let mut targets=Vec::with_capacity(input.targets.len());
        let mut postings=Vec::new();let mut matrix=Vec::new();
        for source in input.targets {
            let code:Vec<u16>=source.text.chars().map(|c|map[&c]).collect();
            let length=code.len();assert!(length<=10);
            let mut chars=[0;10];chars[..length].copy_from_slice(&code);
            let offset=matrix.len();let stride=length+2;
            matrix.resize(offset+(cap+2)*stride,FAR);
            for j in 0..=length {matrix[offset+stride+j+1]=j.min(FAR as usize) as u8;}
            let signature=code.iter().fold(0,|v,&c|v|(1u64<<(c%64)));
            let post_start=postings.len();postings.extend(source.prompts);
            targets.push(Target{chars,length,offset,post_start,post_len:postings.len()-post_start,signature});
        }
        let minima=vec![[0;MAX_CAP+1];targets.len()];let a=alphabet.len();let now=Instant::now();
        let mut frequencies=vec![0u64;a];
        for t in &targets {for &c in &t.chars[..t.length] {frequencies[c as usize]+=1;}}
        let mut child_order:Vec<u16>=(0..a as u16).collect();
        child_order.sort_by_key(|&c|(!alphabet[c as usize].is_ascii_lowercase(),std::cmp::Reverse(frequencies[c as usize]),c));
        Ok(Self{alphabet,targets,postings,matrix,minima,da:vec![0;a],prefix:Vec::new(),weights,
            prompt_count:input.prompt_count,cap,incumbent,best_core:None,
            best_mask:vec![0;(input.prompt_count+63)/64],nodes:0,rows:0,pruned:0,
            start:now,last_progress:now,seconds,emit:true,frontier:Vec::new(),padding:false,child_order,equivalent_skipped:0,
            feasible:[[-1;MAX_CAP+1];11],completion_allowances:[[[-1;11];MAX_CAP+1];11],core_length:None})
    }
    fn text(&self)->String {self.prefix.iter().map(|&c|self.alphabet[c as usize]).collect()}
    fn current_budget(&self)->Option<u8> {
        if self.prefix.len()<self.cap {Some(if self.padding {2}else{budget(self.prefix.len()+1)})}
        else if self.prefix.len()==self.cap && self.prefix.last().is_some_and(|&c|self.alphabet[c as usize]!='s') {Some(budget(self.cap))}
        else {None}
    }
    fn raw(&self)->String {
        let core=self.text();
        if !self.padding {return if self.prefix.len()<self.cap {format!("{core}s")}else{core};}
        let base=if !core.is_empty()&&!core.ends_with('s'){core}else{format!("{core}s")};
        let n=base.chars().count();
        if n==8 {base} else if n+4<=8 {format!("the{}{base}"," ".repeat(8-3-n))}
        else {let mut chars=base.chars();format!("{}{}{}",chars.next().unwrap()," ".repeat(8-n),chars.collect::<String>())}
    }
    fn add_posts(&self,id:usize,mask:&mut [u64]) {
        let t=&self.targets[id];
        for &q in &self.postings[t.post_start..t.post_start+t.post_len] {mask[q as usize/64]|=1u64<<(q%64);}
    }
    fn feasible_budget(&self,target_length:usize,depth:usize)->Option<u8> {
        let k=self.feasible[target_length][depth];if k<0 {None}else{Some(k as u8)}
    }
    fn branches(&mut self,active:&[usize])->Vec<(u16,u64)> {
        let words=(self.prompt_count+63)/64;
        let mut universal=vec![0u64;words];
        let mut masks=vec![0u64;self.alphabet.len()*words];
        let mut present=vec![false;self.alphabet.len()];
        let depth=self.prefix.len();
        for &id in active {
            let t=&self.targets[id];
            let Some(k)=self.feasible_budget(t.length,depth+1) else{continue;};
            if self.minima[id][depth]>k {continue;}
            for &c in &t.chars[..t.length] {present[c as usize]=true;}
            if self.minima[id][depth]<k {self.add_posts(id,&mut universal);}
            else {
                for (position,&c) in t.chars[..t.length].iter().enumerate() {
                    if t.chars[..position].contains(&c) {continue;}
                    self.add_posts(id,&mut masks[c as usize*words..(c as usize+1)*words]);
                }
            }
        }
        let mut branches=Vec::new();let mut absent_used=false;
        for &c in &self.child_order {
            if depth+1==self.cap&&self.alphabet[c as usize]=='s' {continue;}
            if !present[c as usize] {
                if absent_used {self.equivalent_skipped+=1;continue;}
                absent_used=true;
            }
            let mask=&mut masks[c as usize*words..(c as usize+1)*words];
            for (word,&all) in mask.iter_mut().zip(&universal) {*word|=all;}
            let upper=mask_score(mask,&self.weights);
            if upper<=self.incumbent {self.pruned+=1;}else{branches.push((c,upper));}
        }
        branches
    }
    fn upper_mask(&self,active:&[usize])->Vec<u64> {
        let mut mask=vec![0;(self.prompt_count+63)/64];
        for &id in active {self.add_posts(id,&mut mask);}mask
    }
    fn advance(&mut self,id:usize,c:u16,depth:usize)->(u8,bool) {
        self.rows+=1;
        let t=&self.targets[id];let stride=t.length+2;let off=t.offset;
        self.matrix[off+(depth+1)*stride+1]=depth.min(FAR as usize) as u8;
        let mut minimum=self.matrix[off+(depth+1)*stride+1];let mut db=0;
        let allowance=&self.completion_allowances[t.length][depth];
        let mut possible=minimum as i8<=allowance[0];
        for j in 1..=t.length {
            let i1=self.da[t.chars[j-1] as usize];let j1=db;
            let equal=c==t.chars[j-1];if equal {db=j;}
            let extra=if i1>0&&j1>0 {depth-i1-1+1+j-j1-1}else{FAR as usize};
            let trans=if extra<FAR as usize {(self.matrix[off+i1*stride+j1] as usize+extra).min(FAR as usize) as u8}else{FAR};
            let value=(self.matrix[off+depth*stride+j]+if equal{0}else{1})
                .min(self.matrix[off+depth*stride+j+1]+1)
                .min(self.matrix[off+(depth+1)*stride+j]+1).min(trans).min(FAR);
            self.matrix[off+(depth+1)*stride+j+1]=value;minimum=minimum.min(value);
            possible|=value as i8<=allowance[j];
        }
        self.minima[id][depth]=minimum;(minimum,possible)
    }
    fn child(&mut self,active:&[usize],c:u16)->Vec<usize> {
        let depth=self.prefix.len()+1;let mut next=Vec::new();
        for &id in active {
            let t=&self.targets[id];
            let Some(k)=self.feasible_budget(t.length,depth) else{continue;};
            // Missing signature bit proves absence. Collisions only retain work.
            if self.minima[id][depth-1]>=k && t.signature&(1u64<<(c%64))==0 {continue;}
            let (minimum,possible)=self.advance(id,c,depth);
            if minimum<=k&&possible {next.push(id);}
        }
        next
    }
    fn evaluate(&mut self,active:&[usize]) {
        if self.core_length.is_some_and(|n|self.prefix.len()!=n) {return;}
        let Some(k)=self.current_budget() else{return;};
        let depth=self.prefix.len();let mut mask=vec![0;(self.prompt_count+63)/64];
        for &id in active {let t=&self.targets[id];let stride=t.length+2;
            if self.matrix[t.offset+(depth+1)*stride+t.length+1]<=k {self.add_posts(id,&mut mask);}
        }
        let score=mask_score(&mask,&self.weights);
        if score>self.incumbent {
            self.incumbent=score;let core=self.text();
            if self.emit {let raw=self.raw();println!("{{\"event\":\"incumbent\",\"core_hex\":\"{}\",\"raw_hex\":\"{}\",\"typed_length\":{},\"score\":{score},\"coverage_count\":{},\"budget\":{k},\"prompt_ids\":[{}],\"nodes\":{},\"seconds\":{:.6}}}",hex(&core),hex(&raw),raw.chars().count(),mask_count(&mask),ids(&mask),self.nodes,self.start.elapsed().as_secs_f64());}
            self.best_core=Some(core);self.best_mask=mask;
        }
    }
    fn expired(&self)->bool {self.seconds>0.0&&self.start.elapsed().as_secs_f64()>=self.seconds}
    fn dfs(&mut self,active:&[usize],upper:u64)->bool {
        self.nodes+=1;
        if upper<=self.incumbent {self.pruned+=1;return true;}
        self.evaluate(active);
        if self.prefix.len()>=self.core_length.unwrap_or(self.cap) || upper<=self.incumbent {return true;}
        let mut complete=true;
        let branches=self.branches(active);
        for (position,&(symbol,branch_upper)) in branches.iter().enumerate() {
            let c=symbol as usize;
            if self.expired() {
                // Each remaining child is a disjoint resumable core-prefix
                // region. Parent upper bound conservatively applies to it.
                let base=self.text();
                for &(pending,bound) in &branches[position..] {self.frontier.push((format!("{base}{}",self.alphabet[pending as usize]),bound));}
                return false;
            }
            if branch_upper<=self.incumbent {self.pruned+=1;continue;}
            let next=self.child(active,c as u16);
            if next.is_empty() {self.pruned+=1;continue;}
            let child_mask=self.upper_mask(&next);let child_upper=mask_score(&child_mask,&self.weights);
            if child_upper<=self.incumbent {self.pruned+=1;continue;}
            self.prefix.push(c as u16);let old=self.da[c];self.da[c]=self.prefix.len();
            let child_complete=self.dfs(&next,child_upper);complete&=child_complete;
            if self.prefix.len()==1&&self.emit {println!("{{\"event\":\"shard\",\"prefix_hex\":\"{}\",\"complete\":{child_complete},\"initial_upper_bound\":{child_upper},\"incumbent_score\":{},\"seconds\":{:.6}}}",hex(&self.text()),self.incumbent,self.start.elapsed().as_secs_f64());}
            self.da[c]=old;self.prefix.pop();
            if self.emit&&self.last_progress.elapsed()>=Duration::from_secs(5) {
                println!("{{\"event\":\"progress\",\"nodes\":{},\"target_rows\":{},\"pruned\":{},\"incumbent_score\":{},\"seconds\":{:.6}}}",self.nodes,self.rows,self.pruned,self.incumbent,self.start.elapsed().as_secs_f64());
                self.last_progress=Instant::now();
            }
        }
        complete
    }
    fn run(&mut self,prefix:&str)->io::Result<(bool,u64)> {
        if self.core_length.is_some_and(|n|n>self.cap) {return Err(bad("core length exceeds raw cap"));}
        for target_length in 0..=10 {for depth in 0..=self.cap {
            self.feasible[target_length][depth]=(depth..=self.cap).filter(|&length|self.core_length.is_none_or(|n|n==length)).filter_map(|length| {
                let k=if self.padding {2}else if length<self.cap {budget(length+1)}else{budget(length)};
                if length.abs_diff(target_length)<=k as usize {Some(k as i8)}else{None}
            }).max().unwrap_or(-1);
            // Any full edit path crosses this source-prefix boundary either
            // at a target column or inside a transposition arc. Restricting
            // that arc gives a prefix edit path whose cost plus the minimum
            // remaining length difference is no greater than the full path.
            // Thus min_j D(prefix,target[:j])+abs((L-depth)-(tlen-j)) is a
            // lower bound, including unrestricted crossing transpositions.
            for j in 0..=target_length {
                self.completion_allowances[target_length][depth][j]=(depth..=self.cap).filter(|&length|self.core_length.is_none_or(|n|n==length)).map(|length| {
                    let k=if self.padding {2}else if length<self.cap {budget(length+1)}else{budget(length)};
                    k as i8-(length-depth).abs_diff(target_length-j) as i8
                }).max().unwrap_or(-1).max(-1);
            }
        }}
        let mut active:Vec<usize>=(0..self.targets.len()).collect();
        for symbol in prefix.chars() {
            let c=self.alphabet.binary_search(&symbol).map_err(|_|bad("prefix symbol absent from search alphabet"))?;
            if self.prefix.len()>=self.core_length.unwrap_or(self.cap) {return Err(bad("prefix exceeds search depth"));}
            active=self.child(&active,c as u16);self.prefix.push(c as u16);self.da[c]=self.prefix.len();
        }
        let upper=mask_score(&self.upper_mask(&active),&self.weights);
        self.start=Instant::now();self.last_progress=self.start;
        let complete=self.dfs(&active,upper);
        let remaining=self.frontier.iter().map(|(_,b)|*b).max().unwrap_or(0);
        Ok((complete,self.incumbent.max(remaining)))
    }
}

fn main()->io::Result<()> {
    let mut targets=None;let mut memberships=None;let mut prefix=String::new();
    let mut incumbent=0u64;let mut seconds=60.0f64;let mut cap=8usize;let mut weights_file=None;let mut profile=String::from("compact");let mut core_length=None;
    let mut args=std::env::args().skip(1);
    while let Some(key)=args.next() {let value=args.next().ok_or_else(||bad("missing argument value"))?;
        match key.as_str() {
            "--targets"=>targets=Some(value),"--memberships"=>memberships=Some(value),
            "--prefix-hex"=>prefix=unhex(&value)?,
            "--incumbent"=>incumbent=value.parse().map_err(|_|bad("invalid incumbent"))?,
            "--time-limit"=>seconds=value.parse().map_err(|_|bad("invalid time limit"))?,
            "--max-raw-length"=>cap=value.parse().map_err(|_|bad("invalid cap"))?,
            "--core-length"=>core_length=Some(value.parse::<usize>().map_err(|_|bad("invalid core length"))?),
            "--weights"=>weights_file=Some(value),"--profile"=>profile=value,_=>return Err(bad("unknown argument")),
        }
    }
    if !(1..=8).contains(&cap)||!seconds.is_finite()||seconds<0.0 {return Err(bad("invalid cap/time limit"));}
    if profile!="compact"&&profile!="padding" {return Err(bad("profile must be compact or padding"));}
    if profile=="padding"&&cap!=8 {return Err(bad("padding requires cap8"));}
    let began=Instant::now();
    if core_length.is_some_and(|n|n>cap) {return Err(bad("core length exceeds raw cap"));}
    let mut input=load(Path::new(&targets.ok_or_else(||bad("--targets required"))?),Path::new(&memberships.ok_or_else(||bad("--memberships required"))?),cap)?;
    if let Some(length)=core_length {
        let k=if profile=="padding" {2}else{budget((length+1).min(cap))};
        input.targets.retain(|t|t.text.chars().count().abs_diff(length)<=k as usize);
    }
    let source_count=input.source_target_count;let relevant_count=input.targets.len();
    let weights=if let Some(path)=weights_file {
        std::fs::read_to_string(path)?.split_whitespace().map(|v|v.parse::<u64>().map_err(|_|bad("weights must be u64"))).collect::<io::Result<Vec<_>>>()?
    }else{vec![1;input.prompt_count]};
    let mut search=Search::new(input,cap,weights,incumbent,seconds)?;
    search.padding=profile=="padding";
    search.core_length=core_length;
    let core_length_json=core_length.map(|n|n.to_string()).unwrap_or_else(||"null".into());
    let alphabet:String=search.alphabet.iter().collect();
    println!("{{\"event\":\"ready\",\"source_target_count\":{source_count},\"relevant_target_count\":{relevant_count},\"prompt_count\":{},\"alphabet_hex\":\"{}\",\"alphabet_size\":{},\"max_raw_length\":{cap},\"core_length\":{core_length_json},\"profile\":\"{profile}\",\"initial_incumbent\":{incumbent},\"prefix_hex\":\"{}\",\"load_seconds\":{:.6}}}",search.prompt_count,hex(&alphabet),search.alphabet.len(),hex(&prefix),began.elapsed().as_secs_f64());
    let (complete,upper)=search.run(&prefix)?;
    let frontier=search.frontier.iter().map(|(s,b)|format!("{{\"prefix_hex\":\"{}\",\"upper_bound\":{b}}}",hex(s))).collect::<Vec<_>>().join(",");
    let best=search.best_core.as_ref().map(|s|format!("\"{}\"",hex(s))).unwrap_or_else(||"null".into());
    println!("{{\"event\":\"result\",\"complete\":{complete},\"prefix_hex\":\"{}\",\"core_length\":{core_length_json},\"profile\":\"{profile}\",\"incumbent_score\":{},\"best_found_core_hex\":{best},\"certified_upper_bound\":{upper},\"nodes\":{},\"target_rows\":{},\"pruned\":{},\"equivalent_symbols_skipped\":{},\"seconds\":{:.6},\"frontier\":[{frontier}],\"scope\":\"declared finite alphabet; supplied incumbent feasibility is external\"}}",hex(&prefix),search.incumbent,search.nodes,search.rows,search.pruned,search.equivalent_skipped,search.start.elapsed().as_secs_f64());
    io::stdout().flush()?;Ok(())
}

#[cfg(test)] mod tests {
    use super::*;
    fn oracle(a:&[char],b:&[char])->usize {
        let infinity=a.len()+b.len();let n=b.len()+2;
        let mut d=vec![0;(a.len()+2)*n];d[0]=infinity;
        for i in 0..=a.len(){d[(i+1)*n]=infinity;d[(i+1)*n+1]=i;}
        for j in 0..=b.len(){d[j+1]=infinity;d[n+j+1]=j;}
        let mut da=HashMap::new();
        for i in 1..=a.len(){let mut db=0;
            for j in 1..=b.len(){let i1=*da.get(&b[j-1]).unwrap_or(&0);let j1=db;let cost=if a[i-1]==b[j-1]{db=j;0}else{1};
                d[(i+1)*n+j+1]=(d[i*n+j]+cost).min(d[(i+1)*n+j]+1).min(d[i*n+j+1]+1).min(d[i1*n+j1]+i-i1-1+1+j-j1-1);
            }da.insert(a[i-1],i);
        }d[(a.len()+1)*n+b.len()+1]
    }
    fn tiny(cap:usize)->Search {
        let targets=vec![("",vec![0]),("ab",vec![0,1]),("ba",vec![1,2]),("aab",vec![3]),("baba",vec![4]),("aaaaab",vec![5]),("ababababa",vec![6]),("ababababab",vec![7])];
        let input=Input{targets:targets.into_iter().filter(|(s,_)|s.len()<=cap+budget(cap) as usize).map(|(s,p)|InputTarget{text:s.into(),prompts:p}).collect(),prompt_count:8,source_target_count:8};
        let mut s=Search::new(input,cap,vec![1,3,5,1,2,4,2,1],0,0.0).unwrap();
        // Toy alphabet is deliberately reduced AFTER construction. Rebuild
        // IDs so all raw candidates over {a,b,s} can be exhausted in tests.
        let old=s.alphabet.clone();s.alphabet=vec!['a','b','s'];
        for t in &mut s.targets {for c in &mut t.chars[..t.length]{*c=s.alphabet.binary_search(&old[*c as usize]).unwrap() as u16;}t.signature=t.chars[..t.length].iter().fold(0,|m,&c|m|(1u64<<(c%64)));}
        s.da=vec![0;3];s.child_order=vec![0,1,2];s.emit=false;s
    }
    fn brute(s:&Search)->u64 {
        fn visit(s:&Search,c:&mut Vec<char>,best:&mut u64){
            let k=if c.len()<s.cap{Some(if s.padding{2}else{budget(c.len()+1)})}else if c.last()!=Some(&'s'){Some(budget(s.cap))}else{None};
            if let Some(k)=k{let mut mask=vec![0;(s.prompt_count+63)/64];for (id,t) in s.targets.iter().enumerate(){let text:Vec<char>=t.chars[..t.length].iter().map(|&i|s.alphabet[i as usize]).collect();if oracle(c,&text)<=k as usize{s.add_posts(id,&mut mask);}}*best=(*best).max(mask_score(&mask,&s.weights));}
            if c.len()<s.cap{for &a in &s.alphabet{c.push(a);visit(s,c,best);c.pop();}}
        }let mut best=0;visit(s,&mut Vec::new(),&mut best);best
    }
    #[test] fn exhaustive_weighted_maxima(){for cap in [1,4,5,8]{let mut s=tiny(cap);let expected=brute(&s);let (done,upper)=s.run("").unwrap();assert!(done);assert_eq!(s.incumbent,expected,"cap{cap}");assert_eq!(upper,expected);}}
    #[test] fn exhaustive_padding_maximum(){let mut s=tiny(8);s.padding=true;let expected=brute(&s);let(done,upper)=s.run("").unwrap();assert!(done);assert_eq!(s.incumbent,expected);assert_eq!(upper,expected);}
    #[test] fn fixed_length_partition_preserves_global_maximum(){for (cap,padding) in [(4,false),(8,false),(8,true)] {
        let mut whole=tiny(cap);whole.padding=padding;whole.run("").unwrap();let mut maximum=0;
        for length in 0..=cap {let mut s=tiny(cap);s.padding=padding;s.core_length=Some(length);let(done,bound)=s.run("").unwrap();assert!(done);assert_eq!(bound,s.incumbent);maximum=maximum.max(s.incumbent);}
        assert_eq!(maximum,whole.incumbent);
    }}
    #[test] fn suffix_cap_boundary(){let mut s=tiny(8);s.prefix=vec![2;8];assert_eq!(s.current_budget(),None);s.prefix=vec![2;7];assert_eq!(s.current_budget(),Some(2));s.prefix.clear();assert_eq!(s.current_budget(),Some(0));}
    #[test] fn crossing_transposition(){assert_eq!(oracle(&['c','a'],&['a','b','c']),2);}
    #[test] fn initial_threshold_and_prefix(){let mut s=tiny(8);let expected=brute(&s);s.incumbent=expected;let(done,bound)=s.run("a").unwrap();assert!(done);assert_eq!(bound,expected);assert!(s.best_core.is_none());}
    #[test] fn weights_overflow_rejected(){let input=Input{targets:Vec::new(),prompt_count:2,source_target_count:0};assert!(Search::new(input,8,vec![u64::MAX,1],0,0.).is_err());}
}
