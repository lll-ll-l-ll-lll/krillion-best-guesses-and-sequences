//! Atomic one-level frontier expansion; frozen earlier engines are unchanged.
#![allow(dead_code)]
//! Fixed-threshold exception enumeration for exact single-string certificates.
//! Every canonical core whose positive-weight coverage exceeds --threshold is
//! emitted, including scores below an earlier exception. The threshold NEVER
//! rises. Re-score exceptions against all prompts; all other inputs are bounded
//! by threshold plus the number of ignored prompts (for binary weights).
//! The alphabet is built from ALL relevant targets before removing zero-weight
//! memberships. Local absent-character representatives are NOT collapsed.
//! No generated-variant archive or exception vector is retained in production.
//! The caller owns bound-table certification and checkpoint/full-score auditing.
use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

const FAR:u8=3;
const MAX_CAP:usize=8;
const ENGINE_VERSION:&str="single-threshold-search-v1";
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

fn sha256(bytes:&[u8])->String {
    const K:[u32;64]=[
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    let mut h=[0x6a09e667u32,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let bit_length=(bytes.len() as u64).checked_mul(8).expect("bounds file too large");
    let mut padded=bytes.to_vec();padded.push(0x80);
    while padded.len()%64!=56 {padded.push(0);}
    padded.extend(bit_length.to_be_bytes());
    for block in padded.chunks_exact(64) {
        let mut w=[0u32;64];
        for i in 0..16 {w[i]=u32::from_be_bytes(block[i*4..i*4+4].try_into().unwrap());}
        for i in 16..64 {let x=w[i-15];let y=w[i-2];
            let s0=x.rotate_right(7)^x.rotate_right(18)^(x>>3);
            let s1=y.rotate_right(17)^y.rotate_right(19)^(y>>10);
            w[i]=w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut hh]=h;
        for i in 0..64 {
            let s1=e.rotate_right(6)^e.rotate_right(11)^e.rotate_right(25);
            let t1=hh.wrapping_add(s1).wrapping_add((e&f)^(!e&g)).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0=a.rotate_right(2)^a.rotate_right(13)^a.rotate_right(22);
            let t2=s0.wrapping_add((a&b)^(a&c)^(b&c));
            hh=g;g=f;f=e;e=d.wrapping_add(t1);d=c;c=b;b=a;a=t1.wrapping_add(t2);
        }
        for (value,add) in h.iter_mut().zip([a,b,c,d,e,f,g,hh]) {*value=value.wrapping_add(add);}
    }
    h.iter().map(|x|format!("{x:08x}")).collect()
}

fn parse_character_bounds(bytes:&[u8],length:usize)->io::Result<HashMap<(usize,char),u64>> {
    let text=std::str::from_utf8(bytes).map_err(|_|bad("character bounds are not UTF-8"))?;
    let mut bounds=HashMap::new();
    for line in text.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {continue;}
        let fields:Vec<_>=line.split('\t').collect();
        if fields.len()!=3 {return Err(bad("character bounds require three tab-separated fields"));}
        let position=fields[0].trim().parse::<usize>().map_err(|_|bad("invalid bound position"))?;
        if position>=length {return Err(bad("bound position is outside fixed core length"));}
        let scalar=fields[1].trim().parse::<u32>().map_err(|_|bad("invalid character codepoint"))?;
        let symbol=char::from_u32(scalar).ok_or_else(||bad("bound codepoint is not a Unicode scalar"))?;
        let upper=fields[2].trim().parse::<u64>().map_err(|_|bad("bound must be u64"))?;
        if bounds.insert((position,symbol),upper).is_some() {return Err(bad("duplicate position-character bound"));}
    }
    Ok(bounds)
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
    weights:Vec<u64>,prompt_count:usize,cap:usize,incumbent:u64,cutoff:u64,exception_count:u64,
    #[cfg(test)] exception_records:Vec<(String,u64)>,
    best_core:Option<String>,best_mask:Vec<u64>,nodes:u64,rows:u64,pruned:u64,
    start:Instant,last_progress:Instant,seconds:f64,emit:bool,
    frontier:Vec<(String,u64)>,padding:bool,child_order:Vec<u16>,equivalent_skipped:u64,
    feasible:[[i8;MAX_CAP+1];11],
    completion_allowances:[[[i8;11];MAX_CAP+1];11],
    core_length:Option<usize>,
    character_bounds:HashMap<(usize,char),u64>,character_bound_prunes:u64,
}
impl Search {
    fn new(mut input:Input,cap:usize,weights:Vec<u64>,incumbent:u64,seconds:f64)->io::Result<Self> {
        if !(1..=MAX_CAP).contains(&cap) {return Err(bad("cap must be1..8"));}
        if weights.len()!=input.prompt_count {return Err(bad("wrong weight count"));}
        weights.iter().try_fold(0u64,|n,&w|n.checked_add(w)).ok_or_else(||bad("weights overflow u64"))?;
        // Full-data alphabet is essential: ignored-only characters can change
        // full coverage even when their positive-weight coverage is identical.
        let mut chars:BTreeSet<char>=('a'..='z').collect();
        for t in &input.targets {chars.extend(t.text.chars());}
        for target in &mut input.targets {target.prompts.retain(|&qid|weights[qid as usize]>0);}
        input.targets.retain(|target|!target.prompts.is_empty());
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
            prompt_count:input.prompt_count,cap,incumbent,cutoff:incumbent,exception_count:0,
            #[cfg(test)] exception_records:Vec::new(),best_core:None,
            best_mask:vec![0;(input.prompt_count+63)/64],nodes:0,rows:0,pruned:0,
            start:now,last_progress:now,seconds,emit:true,frontier:Vec::new(),padding:false,child_order,equivalent_skipped:0,
            feasible:[[-1;MAX_CAP+1];11],completion_allowances:[[[-1;11];MAX_CAP+1];11],core_length:None,
            character_bounds:HashMap::new(),character_bound_prunes:0})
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
    fn character_bound(&self,position:usize,symbol:u16)->u64 {
        *self.character_bounds.get(&(position,self.alphabet[symbol as usize])).unwrap_or(&u64::MAX)
    }
    fn prefix_character_bound(&self)->u64 {
        self.prefix.iter().enumerate().map(|(p,&c)|self.character_bound(p,c)).min().unwrap_or(u64::MAX)
    }
    fn branches(&mut self,active:&[usize],inherited_upper:u64)->Vec<(u16,u64)> {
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
        let mut branches=Vec::new();
        for &c in &self.child_order {
            if depth+1==self.cap&&self.alphabet[c as usize]=='s' {continue;}
            let mask=&mut masks[c as usize*words..(c as usize+1)*words];
            for (word,&all) in mask.iter_mut().zip(&universal) {*word|=all;}
            let unbounded=mask_score(mask,&self.weights).min(inherited_upper);
            let upper=unbounded.min(self.character_bound(depth,c));
            if unbounded>self.cutoff && upper<=self.cutoff {self.character_bound_prunes+=1;}
            if upper<=self.cutoff {self.pruned+=1;}else{branches.push((c,upper));}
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
        if score>self.cutoff {
            self.exception_count+=1;
            let core=self.text();
            #[cfg(test)] self.exception_records.push((core.clone(),score));
            if self.emit {let raw=self.raw();println!("{{\"event\":\"exception\",\"mask_scope\":\"positive_weight_prompts\",\"core_hex\":\"{}\",\"raw_hex\":\"{}\",\"typed_length\":{},\"score\":{score},\"coverage_count\":{},\"budget\":{k},\"prompt_ids\":[{}],\"nodes\":{},\"seconds\":{:.6}}}",hex(&core),hex(&raw),raw.chars().count(),mask_count(&mask),ids(&mask),self.nodes,self.start.elapsed().as_secs_f64());}
            if score>self.incumbent {
                self.incumbent=score;self.best_core=Some(core);self.best_mask=mask;
            }
        }
    }

    fn expired(&self)->bool {self.seconds>0.0&&self.start.elapsed().as_secs_f64()>=self.seconds}
    fn dfs(&mut self,active:&[usize],upper:u64)->bool {
        self.nodes+=1;
        if upper<=self.cutoff {self.pruned+=1;return true;}
        self.evaluate(active);
        if self.prefix.len()>=self.core_length.unwrap_or(self.cap) || upper<=self.cutoff {return true;}
        let mut complete=true;
        let branches=self.branches(active,upper);
        for (position,&(symbol,branch_upper)) in branches.iter().enumerate() {
            let c=symbol as usize;
            if self.expired() {
                // Each remaining child is a disjoint resumable core-prefix
                // region. Parent upper bound conservatively applies to it.
                let base=self.text();
                for &(pending,bound) in &branches[position..] {self.frontier.push((format!("{base}{}",self.alphabet[pending as usize]),bound));}
                return false;
            }
            if branch_upper<=self.cutoff {self.pruned+=1;continue;}
            let next=self.child(active,c as u16);
            if next.is_empty() {self.pruned+=1;continue;}
            // Keep every inherited restriction, including a bound supplied for
            // an earlier character. Recomputed DP masks can be looser.
            let child_mask=self.upper_mask(&next);let child_upper=mask_score(&child_mask,&self.weights).min(branch_upper);
            if child_upper<=self.cutoff {self.pruned+=1;continue;}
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
        let unbounded=mask_score(&self.upper_mask(&active),&self.weights);
        let upper=unbounded.min(self.prefix_character_bound());
        if unbounded>self.cutoff && upper<=self.cutoff {self.character_bound_prunes+=1;}
        self.start=Instant::now();self.last_progress=self.start;
        let complete=self.dfs(&active,upper);
        let remaining=self.frontier.iter().map(|(_,b)|*b).max().unwrap_or(0);
        Ok((complete,self.incumbent.max(remaining)))
    }
}

fn original_main()->io::Result<()> {
    let mut targets=None;let mut memberships=None;let mut prefix=String::new();
    let mut incumbent=0u64;let mut seconds=60.0f64;let mut cap=8usize;let mut weights_file=None;let mut profile=String::from("compact");let mut core_length=None;let mut bounds_file=None;
    let mut args=std::env::args().skip(1);
    while let Some(key)=args.next() {let value=args.next().ok_or_else(||bad("missing argument value"))?;
        match key.as_str() {
            "--targets"=>targets=Some(value),"--memberships"=>memberships=Some(value),
            "--prefix-hex"=>prefix=unhex(&value)?,
            "--incumbent"|"--threshold"=>incumbent=value.parse().map_err(|_|bad("invalid threshold"))?,
            "--time-limit"=>seconds=value.parse().map_err(|_|bad("invalid time limit"))?,
            "--max-raw-length"=>cap=value.parse().map_err(|_|bad("invalid cap"))?,
            "--core-length"=>core_length=Some(value.parse::<usize>().map_err(|_|bad("invalid core length"))?),
            "--character-bounds"=>bounds_file=Some(value),
            "--weights"=>weights_file=Some(value),"--profile"=>profile=value,_=>return Err(bad("unknown argument")),
        }
    }
    if !(1..=8).contains(&cap)||!seconds.is_finite()||seconds<0.0 {return Err(bad("invalid cap/time limit"));}
    if profile!="compact"&&profile!="padding" {return Err(bad("profile must be compact or padding"));}
    if profile=="padding"&&cap!=8 {return Err(bad("padding requires cap8"));}
    if bounds_file.is_some()&&(core_length.is_none()||profile!="compact") {return Err(bad("external character bounds require a fixed compact core length"));}
    let began=Instant::now();
    if core_length.is_some_and(|n|n>cap) {return Err(bad("core length exceeds raw cap"));}
    let mut input=load(Path::new(&targets.ok_or_else(||bad("--targets required"))?),Path::new(&memberships.ok_or_else(||bad("--memberships required"))?),cap)?;
    if let Some(length)=core_length {
        let k=if profile=="padding" {2}else{budget((length+1).min(cap))};
        input.targets.retain(|t|t.text.chars().count().abs_diff(length)<=k as usize);
    }
    let source_count=input.source_target_count;let length_eligible_count=input.targets.len();
    let weights=if let Some(path)=weights_file {
        std::fs::read_to_string(path)?.split_whitespace().map(|v|v.parse::<u64>().map_err(|_|bad("weights must be u64"))).collect::<io::Result<Vec<_>>>()?
    }else{vec![1;input.prompt_count]};
    let mut search=Search::new(input,cap,weights,incumbent,seconds)?;
    let bounds_sha_json=if let Some(path)=bounds_file {
        let bytes=std::fs::read(path)?;
        search.character_bounds=parse_character_bounds(&bytes,core_length.unwrap())?;
        format!("\"{}\"",sha256(&bytes))
    }else{"null".into()};
    let bound_entries=search.character_bounds.len();
    let relevant_count=search.targets.len();
    let positive_prompt_count=search.weights.iter().filter(|&&w|w>0).count();
    search.padding=profile=="padding";
    search.core_length=core_length;
    let core_length_json=core_length.map(|n|n.to_string()).unwrap_or_else(||"null".into());
    let alphabet:String=search.alphabet.iter().collect();
    println!("{{\"event\":\"ready\",\"fixed_threshold\":{incumbent},\"full_global_alphabet\":true,\"local_absent_equivalence_skipping\":false,\"engine_version\":\"{ENGINE_VERSION}\",\"mask_scope\":\"positive_weight_prompts\",\"character_bounds_sha256\":{bounds_sha_json},\"character_bound_entries\":{bound_entries},\"character_bounds_scope\":\"externally certified upper bounds on complete eligible queries\",\"target_domain\":\"full length plus or minus typed allowance, including L+2 for radius2\",\"source_target_count\":{source_count},\"length_eligible_target_count\":{length_eligible_count},\"relevant_target_count\":{relevant_count},\"positive_weight_prompt_count\":{positive_prompt_count},\"prompt_count\":{},\"alphabet_hex\":\"{}\",\"alphabet_size\":{},\"max_raw_length\":{cap},\"core_length\":{core_length_json},\"profile\":\"{profile}\",\"initial_incumbent\":{incumbent},\"prefix_hex\":\"{}\",\"load_seconds\":{:.6}}}",search.prompt_count,hex(&alphabet),search.alphabet.len(),hex(&prefix),began.elapsed().as_secs_f64());
    let (complete,upper)=search.run(&prefix)?;
    let fixed_threshold=search.cutoff;
    let exception_count=search.exception_count;
    let maximum_exception_score=if exception_count>0 {search.incumbent.to_string()}else{"null".into()};
    let frontier=search.frontier.iter().map(|(s,b)|format!("{{\"prefix_hex\":\"{}\",\"upper_bound\":{b}}}",hex(s))).collect::<Vec<_>>().join(",");
    let best=search.best_core.as_ref().map(|s|format!("\"{}\"",hex(s))).unwrap_or_else(||"null".into());
    println!("{{\"event\":\"result\",\"fixed_threshold\":{fixed_threshold},\"exception_count\":{exception_count},\"maximum_exception_score\":{maximum_exception_score},\"engine_version\":\"{ENGINE_VERSION}\",\"mask_scope\":\"positive_weight_prompts\",\"character_bounds_sha256\":{bounds_sha_json},\"character_bound_entries\":{bound_entries},\"character_bound_prunes\":{},\"complete\":{complete},\"prefix_hex\":\"{}\",\"core_length\":{core_length_json},\"profile\":\"{profile}\",\"incumbent_score\":{},\"best_found_core_hex\":{best},\"certified_upper_bound\":{upper},\"nodes\":{},\"target_rows\":{},\"pruned\":{},\"equivalent_symbols_skipped\":{},\"seconds\":{:.6},\"frontier\":[{frontier}],\"scope\":\"complete exception enumeration within the declared alphabet when complete=true, conditional on externally certified bounds; threshold is fixed and needs no feasible witness\"}}",search.character_bound_prunes,hex(&prefix),search.incumbent,search.nodes,search.rows,search.pruned,search.equivalent_skipped,search.start.elapsed().as_secs_f64());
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
    pub(super) fn tiny(cap:usize)->Search {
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
    #[test] fn initial_threshold_and_prefix(){let mut s=tiny(8);let expected=brute(&s);s.incumbent=expected;s.cutoff=expected;let(done,bound)=s.run("a").unwrap();assert!(done);assert_eq!(bound,expected);assert!(s.best_core.is_none());}
    #[test] fn weights_overflow_rejected(){let input=Input{targets:Vec::new(),prompt_count:2,source_target_count:0};assert!(Search::new(input,8,vec![u64::MAX,1],0,0.).is_err());}
    #[test] fn zero_weight_memberships_removed_but_full_alphabet_retained(){
        let input=Input{targets:vec![InputTarget{text:"жжж".into(),prompts:vec![0]},InputTarget{text:"ab".into(),prompts:vec![0,1]}],prompt_count:2,source_target_count:2};
        let mut s=Search::new(input,8,vec![0,7],0,0.).unwrap();s.emit=false;
        assert_eq!(s.targets.len(),1);assert_eq!(s.postings,vec![1]);assert!(s.alphabet.contains(&'ж'));
        assert_eq!(brute(&{let mut t=tiny(4);t.weights=vec![0;8];t}),0);
        let(done,bound)=s.run("").unwrap();assert!(done);assert_eq!(bound,7);assert_eq!(ids(&s.best_mask),"1");
    }
    #[test] fn all_zero_weights_have_exact_zero_optimum(){
        let input=Input{targets:vec![InputTarget{text:"жжж".into(),prompts:vec![0]}],prompt_count:1,source_target_count:1};
        let mut s=Search::new(input,8,vec![0],0,0.).unwrap();s.emit=false;
        assert!(s.targets.is_empty());assert!(s.postings.is_empty());assert!(s.alphabet.contains(&'ж'));
        let(done,bound)=s.run("").unwrap();assert!(done);assert_eq!(bound,0);assert!(s.frontier.is_empty());
    }

    pub(super) fn fixed_cases(s:&Search,length:usize)->Vec<(String,u64)> {
        fn visit(s:&Search,length:usize,chars:&mut Vec<char>,out:&mut Vec<(String,u64)>) {
            if chars.len()==length {
                if length==s.cap && chars.last()==Some(&'s') {return;}
                let k=if s.padding {2}else{budget((length+1).min(s.cap))};
                let mut mask=vec![0;(s.prompt_count+63)/64];
                for (id,t) in s.targets.iter().enumerate() {
                    let text:Vec<char>=t.chars[..t.length].iter().map(|&c|s.alphabet[c as usize]).collect();
                    if oracle(chars,&text)<=k as usize {s.add_posts(id,&mut mask);}
                }
                out.push((chars.iter().collect(),mask_score(&mask,&s.weights)));return;
            }
            for &c in &s.alphabet {chars.push(c);visit(s,length,chars,out);chars.pop();}
        }
        let mut out=Vec::new();visit(s,length,&mut Vec::new(),&mut out);out
    }
    pub(super) fn exact_character_table(cases:&[(String,u64)],length:usize,alphabet:&[char])->HashMap<(usize,char),u64> {
        let mut table=HashMap::new();
        for p in 0..length {for &c in alphabet {table.insert((p,c),0);}}
        for (core,score) in cases {for (p,c) in core.chars().enumerate() {
            let value=table.get_mut(&(p,c)).unwrap();*value=(*value).max(*score);
        }}table
    }
    #[test] fn sound_position_tables_match_exhaustive_fixed_maxima(){
        for length in [0,4,5,6,7,8] {
            let unbounded=tiny(8);let cases=fixed_cases(&unbounded,length);
            let expected=cases.iter().map(|(_,w)|*w).max().unwrap_or(0);
            let table=exact_character_table(&cases,length,&unbounded.alphabet);
            for subset in [false,true] {
                let mut s=tiny(8);s.core_length=Some(length);s.character_bounds=table.clone();
                if subset {s.character_bounds.retain(|(p,c),_|p%2==0&&*c=='a');}
                let(done,upper)=s.run("").unwrap();assert!(done);assert_eq!(upper,expected);assert_eq!(s.incumbent,expected);
            }
        }
    }
    #[test] fn character_bound_prefix_resume_and_incumbent_threshold(){
        let base=tiny(8);let length=7;let cases=fixed_cases(&base,length);
        let table=exact_character_table(&cases,length,&base.alphabet);
        let expected=cases.iter().map(|(_,w)|*w).max().unwrap();
        for prefix in ["a","ab","s","ss"] {
            let local=cases.iter().filter(|(c,_)|c.starts_with(prefix)).map(|(_,w)|*w).max().unwrap_or(0);
            let mut s=tiny(8);s.core_length=Some(length);s.character_bounds=table.clone();
            let(done,upper)=s.run(prefix).unwrap();assert!(done);assert_eq!(upper,local);
        }
        let mut threshold=tiny(8);threshold.core_length=Some(length);threshold.character_bounds=table;
        threshold.incumbent=expected;threshold.cutoff=expected;let(done,upper)=threshold.run("").unwrap();
        assert!(done);assert_eq!(upper,expected);assert!(threshold.best_core.is_none());
        assert!(threshold.frontier.is_empty());
    }
    #[test] fn character_bound_checkpoints_retain_inherited_upper(){
        let base=tiny(8);let length=8;let cases=fixed_cases(&base,length);
        let table=exact_character_table(&cases,length,&base.alphabet);
        let mut s=tiny(8);s.core_length=Some(length);s.character_bounds=table.clone();s.seconds=1e-12;
        let(done,upper)=s.run("a").unwrap();assert!(!done);assert!(!s.frontier.is_empty());
        let parent_bound=*table.get(&(0,'a')).unwrap();
        assert!(s.frontier.iter().all(|(p,b)|p.starts_with('a')&&p.chars().count()>1&&*b<=parent_bound));
        for (i,(prefix,bound)) in s.frontier.iter().enumerate() {
            assert!(!s.frontier.iter().enumerate().any(|(j,(other,_))|i!=j&&other.starts_with(prefix)));
            let expected=cases.iter().filter(|(c,_)|c.starts_with(prefix)).map(|(_,w)|*w).max().unwrap_or(0);
            assert!(*bound>=expected);
            let mut resumed=tiny(8);resumed.core_length=Some(length);resumed.character_bounds=table.clone();
            let(complete,actual)=resumed.run(prefix).unwrap();assert!(complete);assert_eq!(actual,expected);
        }
        assert!(upper>=cases.iter().filter(|(c,_)|c.starts_with('a')).map(|(_,w)|*w).max().unwrap_or(0));
    }
    #[test] fn full_l_plus_two_targets_and_mixed_transpose_are_preserved(){
        for (length,core,target) in [(7,"aaaaaaa","aaaaaaaab"),(8,"aaaaaaaa","aaaaaaaaab"),
                                    (8,"caabcdef","abcabcdef")] {
            let a:Vec<char>=core.chars().collect();let b:Vec<char>=target.chars().collect();assert_eq!(oracle(&a,&b),2);
            let input=Input{targets:vec![InputTarget{text:target.into(),prompts:vec![0,1]}],prompt_count:2,source_target_count:1};
            let mut s=Search::new(input,8,vec![0,9],0,0.).unwrap();s.emit=false;s.core_length=Some(length);
            for (p,c) in core.chars().enumerate(){s.character_bounds.insert((p,c),9);}
            assert_eq!(s.targets.len(),1);assert_eq!(s.postings,vec![1]);
            let(done,upper)=s.run(core).unwrap();assert!(done);assert_eq!(upper,9);assert_eq!(ids(&s.best_mask),"1");
        }
    }
    #[test] fn bound_tsv_validation_and_hash_vectors(){
        let text=b"# comment\n0\t97\t7\n1\t946\t18446744073709551615\n";
        let parsed=parse_character_bounds(text,2).unwrap();assert_eq!(parsed[&(0,'a')],7);assert_eq!(parsed[&(1,'β')],u64::MAX);
        assert!(parse_character_bounds(b"",8).unwrap().is_empty());
        for bad_text in ["0\t97\t1\n0\t97\t1","2\t97\t1","0\t55296\t1","0\t1114112\t1",
                         "0\t97\t-1","0 97 1","-1\t97\t1"] {
            assert!(parse_character_bounds(bad_text.as_bytes(),2).is_err(),"{bad_text}");
        }
        assert_eq!(sha256(b""),"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256(b"abc"),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    }
    #[test] fn every_exception_survives_larger_earlier_scores() {
        for length in [4,5,7,8] {
            let reference=tiny(8);let cases=fixed_cases(&reference,length);
            for cutoff in [0,1,3,5,8] {
                let expected:std::collections::BTreeMap<_,_>=cases.iter().filter(|(_,w)|*w>cutoff).cloned().collect();
                let mut actual=tiny(8);actual.core_length=Some(length);actual.cutoff=cutoff;actual.incumbent=cutoff;
                let(done,_)=actual.run("").unwrap();assert!(done);
                let got:std::collections::BTreeMap<_,_>=actual.exception_records.iter().cloned().collect();
                assert_eq!(got,expected,"length{length} cutoff{cutoff}");
                assert_eq!(actual.exception_count,expected.len() as u64);assert_eq!(actual.cutoff,cutoff);
            }
        }
    }
    #[test] fn bounded_exception_sets_and_prefixes_match_oracle() {
        let reference=tiny(8);let length=7;let cases=fixed_cases(&reference,length);
        let table=exact_character_table(&cases,length,&reference.alphabet);
        for prefix in ["a","ab","s","ss"] {
            let cutoff=3;
            let expected:std::collections::BTreeMap<_,_>=cases.iter().filter(|(c,w)|c.starts_with(prefix)&&*w>cutoff).cloned().collect();
            let mut actual=tiny(8);actual.core_length=Some(length);actual.cutoff=cutoff;actual.incumbent=cutoff;actual.character_bounds=table.clone();
            let(done,_)=actual.run(prefix).unwrap();assert!(done);
            assert_eq!(actual.exception_records.iter().cloned().collect::<std::collections::BTreeMap<_,_>>(),expected);
        }
    }
    #[test] fn ignored_only_unicode_is_still_an_exception_candidate() {
        let input=Input{targets:vec![InputTarget{text:"abca".into(),prompts:vec![0]},InputTarget{text:"abжa".into(),prompts:vec![1]}],prompt_count:2,source_target_count:2};
        let mut s=Search::new(input,8,vec![1,0],0,0.).unwrap();s.emit=false;s.core_length=Some(4);
        let(done,_)=s.run("abжa").unwrap();assert!(done);assert_eq!(s.exception_records,vec![("abжa".into(),1)]);
    }

}

const EXPANDER_VERSION:&str="single-frontier-expander-v1";
#[derive(Clone,Debug,PartialEq)]
struct ExpandRegion {prefix:String,upper:u64}
#[derive(Default)]
struct ExpandTrie {children:HashMap<u16,usize>,terminal:Option<usize>,priority:u64}
#[derive(Clone,Debug)]
struct ExpandException {core:String,raw:String,score:u64,mask:Vec<u64>,budget:u8}
#[derive(Clone,Debug)]
struct ExpandTransition {id:usize,parent:ExpandRegion,processed:bool,parent_upper:u64,children:Vec<ExpandRegion>,exceptions:Vec<ExpandException>}
#[derive(Default)]
struct ExpandStats {processed:usize,retained:usize,output_regions:usize,exception_count:usize,character_prunes:u64}
fn parse_expand_regions(bytes:&[u8],length:usize)->io::Result<Vec<ExpandRegion>> {
    let text=std::str::from_utf8(bytes).map_err(|_|bad("frontier must be UTF-8"))?;
    let mut regions=Vec::new();
    for line in text.lines() {
        if line.is_empty() {continue;}
        let (p,b)=line.split_once('\t').ok_or_else(||bad("prefix-hex TAB upper required"))?;
        let prefix=unhex(p)?;
        if hex(&prefix)!=p || prefix.chars().count()>length {return Err(bad("invalid frontier prefix"));}
        regions.push(ExpandRegion{prefix,upper:b.parse().map_err(|_|bad("invalid inherited bound"))?});
    }
    let mut ordered:Vec<_>=regions.iter().map(|r|r.prefix.as_str()).collect();ordered.sort();
    if ordered.windows(2).any(|r|r[1].starts_with(r[0])) {return Err(bad("overlapping frontier prefixes"));}
    Ok(regions)
}
fn print_transition(t:&ExpandTransition) {
    let children=t.children.iter().map(|r|format!("{{\"prefix_hex\":\"{}\",\"upper_bound\":{}}}",hex(&r.prefix),r.upper)).collect::<Vec<_>>().join(",");
    let exceptions=t.exceptions.iter().map(|e|format!("{{\"raw_hex\":\"{}\",\"core_hex\":\"{}\",\"typed_length\":{},\"budget\":{},\"score\":{},\"coverage_count\":{},\"prompt_ids\":[{}]}}",hex(&e.raw),hex(&e.core),e.raw.chars().count(),e.budget,e.score,mask_count(&e.mask),ids(&e.mask))).collect::<Vec<_>>().join(",");
    println!("{{\"event\":\"parent\",\"parent_id\":{},\"prefix_hex\":\"{}\",\"inherited_upper\":{},\"processed\":{},\"parent_upper\":{},\"children\":[{children}],\"exceptions\":[{exceptions}]}}",t.id,hex(&t.parent.prefix),t.parent.upper,t.processed,t.parent_upper);
}
impl Search {
    fn prepare_expansion(&mut self) {
        let length=self.core_length.unwrap();
        let k=budget((length+1).min(self.cap));
        for n in 0..=10 {for depth in 0..=self.cap {
            self.feasible[n][depth]=if depth<=length && n.abs_diff(length)<=k as usize {k as i8}else{-1};
            for j in 0..=n {
                self.completion_allowances[n][depth][j]=if depth<=length {
                    (k as i8-(length-depth).abs_diff(n-j) as i8).max(-1)
                }else{-1};
            }
        }}
    }
    fn expansion_mask(&self,active:&[usize],terminal:bool)->Vec<u64> {
        let mut mask=vec![0;(self.prompt_count+63)/64];
        if terminal {
            let Some(k)=self.current_budget() else{return mask;};let depth=self.prefix.len();
            for &id in active {let t=&self.targets[id];
                if self.matrix[t.offset+(depth+1)*(t.length+2)+t.length+1]<=k {self.add_posts(id,&mut mask);}
            }
        }else {for &id in active {self.add_posts(id,&mut mask);}}
        mask
    }
    fn expansion_leaf(&self,active:&[usize])->Option<ExpandException> {
        let k=self.current_budget()?;let mask=self.expansion_mask(active,true);let score=mask_score(&mask,&self.weights);
        if score<=self.cutoff {None}else{Some(ExpandException{core:self.text(),raw:self.raw(),score,mask,budget:k})}
    }
    fn expand_parent(&mut self,id:usize,parent:&ExpandRegion,active:&[usize],stats:&mut ExpandStats)->ExpandTransition {
        let unchanged=||ExpandTransition{id,parent:parent.clone(),processed:false,parent_upper:parent.upper,children:Vec::new(),exceptions:Vec::new()};
        if self.expired() {return unchanged();}
        let terminal=self.prefix.len()==self.core_length.unwrap();
        let upper=mask_score(&self.expansion_mask(active,terminal),&self.weights).min(parent.upper).min(self.prefix_character_bound());
        let mut transition=ExpandTransition{id,parent:parent.clone(),processed:true,parent_upper:upper,children:Vec::new(),exceptions:Vec::new()};
        if upper<=self.cutoff {return transition;}
        if terminal {
            if let Some(e)=self.expansion_leaf(active) {transition.exceptions.push(e);}
            return transition;
        }
        // Buffer only one parent's complete replacement. Never publish partial
        // children or exceptions if this parent runs out of time.
        let depth=self.prefix.len();
        for i in 0..self.child_order.len() {
            if self.expired() {return unchanged();}
            let symbol=self.child_order[i];let c=symbol as usize;
            if depth+1==self.cap && self.alphabet[c]=='s' {continue;}
            let cheap=upper.min(self.character_bound(depth,symbol));
            if cheap<=self.cutoff {stats.character_prunes+=1;continue;}
            let next=self.child(active,symbol);
            if next.is_empty() {continue;}
            self.prefix.push(symbol);let old=self.da[c];self.da[c]=self.prefix.len();
            let leaf=self.prefix.len()==self.core_length.unwrap();
            let child_upper=mask_score(&self.expansion_mask(&next,leaf),&self.weights).min(cheap).min(self.prefix_character_bound());
            if child_upper>self.cutoff {
                if leaf {
                    if let Some(e)=self.expansion_leaf(&next) {transition.exceptions.push(e);}
                }else {transition.children.push(ExpandRegion{prefix:self.text(),upper:child_upper});}
            }
            self.da[c]=old;self.prefix.pop();
        }
        transition
    }
    fn expansion_trie_visit<F:FnMut(ExpandTransition)>(&mut self,node:usize,trie:&[ExpandTrie],active:&[usize],regions:&[ExpandRegion],processed:&mut [bool],stats:&mut ExpandStats,emit:&mut F) {
        if self.expired() {return;}
        self.nodes+=1;
        if let Some(id)=trie[node].terminal {
            let transition=self.expand_parent(id,&regions[id],active,stats);
            if transition.processed {
                stats.processed+=1;stats.output_regions+=transition.children.len();stats.exception_count+=transition.exceptions.len();
                processed[id]=true;emit(transition);
            }
            return;
        }
        let mut children:Vec<_>=trie[node].children.iter().map(|(&c,&n)|(c,n)).collect();
        children.sort_by_key(|&(c,n)|(std::cmp::Reverse(trie[n].priority),c));
        for (c,n) in children {
            if self.expired() {return;}
            let next=self.child(active,c);self.prefix.push(c);let old=self.da[c as usize];self.da[c as usize]=self.prefix.len();
            self.expansion_trie_visit(n,trie,&next,regions,processed,stats,emit);
            self.da[c as usize]=old;self.prefix.pop();
        }
    }
    fn expand_batch<F:FnMut(ExpandTransition)>(&mut self,regions:&[ExpandRegion],mut emit:F)->io::Result<ExpandStats> {
        let length=self.core_length.ok_or_else(||bad("fixed core length required"))?;
        if length>self.cap || !self.prefix.is_empty() || self.padding {return Err(bad("fresh compact fixed-length search required"));}
        let mut trie=vec![ExpandTrie::default()];
        for (id,region) in regions.iter().enumerate() {
            if region.prefix.chars().count()>length {return Err(bad("overlong prefix"));}
            let mut node=0;trie[node].priority=trie[node].priority.max(region.upper);
            for c in region.prefix.chars() {
                if trie[node].terminal.is_some() {return Err(bad("overlapping prefixes"));}
                let code=self.alphabet.binary_search(&c).map_err(|_|bad("prefix outside full alphabet"))? as u16;
                node=if let Some(&n)=trie[node].children.get(&code){n}else{
                    let n=trie.len();trie.push(ExpandTrie::default());trie[node].children.insert(code,n);n
                };trie[node].priority=trie[node].priority.max(region.upper);
            }
            if trie[node].terminal.is_some() || !trie[node].children.is_empty() {return Err(bad("overlapping prefixes"));}
            trie[node].terminal=Some(id);
        }
        self.prepare_expansion();self.start=Instant::now();
        let active:Vec<_>=(0..self.targets.len()).collect();
        let mut processed=vec![false;regions.len()];let mut stats=ExpandStats::default();
        self.expansion_trie_visit(0,&trie,&active,regions,&mut processed,&mut stats,&mut emit);
        for (id,parent) in regions.iter().enumerate() {
            if !processed[id] {
                stats.retained+=1;stats.output_regions+=1;
                emit(ExpandTransition{id,parent:parent.clone(),processed:false,parent_upper:parent.upper,children:Vec::new(),exceptions:Vec::new()});
            }
        }
        Ok(stats)
    }
}
fn main()->io::Result<()> {
    let mut options=HashMap::new();let mut args=std::env::args().skip(1);
    while let Some(k)=args.next(){let v=args.next().ok_or_else(||bad("missing option value"))?;if options.insert(k,v).is_some(){return Err(bad("duplicate option"));}}
    let accepted=["--targets","--memberships","--weights","--character-bounds","--frontier","--core-length","--threshold","--time-limit"];
    if options.keys().any(|k|!accepted.contains(&k.as_str())) {return Err(bad("unknown option"));}
    let required=|k:&str|options.get(k).ok_or_else(||bad(&format!("{k} required")));
    let length:usize=required("--core-length")?.parse().map_err(|_|bad("invalid length"))?;
    if length>8 {return Err(bad("core length exceeds8"));}
    let cutoff:u64=required("--threshold")?.parse().map_err(|_|bad("invalid threshold"))?;
    let seconds:f64=required("--time-limit")?.parse().map_err(|_|bad("invalid time limit"))?;
    if !seconds.is_finite() || seconds<0.0 || seconds>60.0 {return Err(bad("time limit must be0..60"));}
    let began=Instant::now();let frontier_bytes=std::fs::read(required("--frontier")?)?;
    let regions=parse_expand_regions(&frontier_bytes,length)?;
    let mut input=load(Path::new(required("--targets")?),Path::new(required("--memberships")?),8)?;
    let k=budget((length+1).min(8));input.targets.retain(|t|t.text.chars().count().abs_diff(length)<=k as usize);
    let source_count=input.source_target_count;let eligible_count=input.targets.len();let prompt_count=input.prompt_count;
    let weight_bytes=std::fs::read(required("--weights")?)?;
    let weights=std::str::from_utf8(&weight_bytes).map_err(|_|bad("weights not UTF-8"))?.split_whitespace().map(|v|v.parse::<u64>().map_err(|_|bad("invalid weight"))).collect::<io::Result<Vec<_>>>()?;
    let bound_bytes=std::fs::read(required("--character-bounds")?)?;
    let mut search=Search::new(input,8,weights,cutoff,seconds)?;search.core_length=Some(length);search.emit=false;
    search.character_bounds=parse_character_bounds(&bound_bytes,length)?;
    let alphabet:String=search.alphabet.iter().collect();let region_count=regions.len();
    println!("{{\"event\":\"ready\",\"engine_version\":\"{EXPANDER_VERSION}\",\"fixed_threshold\":{cutoff},\"full_global_alphabet\":true,\"local_absent_equivalence_skipping\":false,\"core_length\":{length},\"profile\":\"compact\",\"max_raw_length\":8,\"prompt_count\":{prompt_count},\"source_target_count\":{source_count},\"length_eligible_target_count\":{eligible_count},\"positive_weight_target_count\":{},\"alphabet_hex\":\"{}\",\"alphabet_size\":{},\"frontier_sha256\":\"{}\",\"weights_sha256\":\"{}\",\"character_bounds_sha256\":\"{}\",\"input_regions\":{region_count},\"load_seconds\":{:.6}}}",search.targets.len(),hex(&alphabet),search.alphabet.len(),sha256(&frontier_bytes),sha256(&weight_bytes),sha256(&bound_bytes),began.elapsed().as_secs_f64());
    let stats=search.expand_batch(&regions,|t|print_transition(&t))?;
    println!("{{\"event\":\"result\",\"engine_version\":\"{EXPANDER_VERSION}\",\"fixed_threshold\":{cutoff},\"core_length\":{length},\"input_regions\":{region_count},\"processed_parents\":{},\"retained_parents\":{},\"all_parents_processed\":{},\"output_regions\":{},\"output_frontier_empty\":{},\"exception_count\":{},\"character_bound_prunes\":{},\"nodes\":{},\"target_rows\":{},\"seconds\":{:.6},\"scope\":\"Atomic one-level replacements of exactly the supplied prefix cover; unprocessed parents remain unchanged. Exceptions require complete-bank rescoring.\"}}",stats.processed,stats.retained,stats.retained==0,stats.output_regions,stats.output_regions==0,stats.exception_count,stats.character_prunes,search.nodes,search.rows,search.start.elapsed().as_secs_f64());
    io::stdout().flush()?;Ok(())
}

#[cfg(test)] mod expansion_tests {
    use super::*;
    use super::tests::{tiny,fixed_cases,exact_character_table};
    fn collect(s:&mut Search,regions:&[ExpandRegion])->(ExpandStats,Vec<ExpandTransition>) {
        let mut transitions=Vec::new();let stats=s.expand_batch(regions,|t|transitions.push(t)).unwrap();(stats,transitions)
    }
    fn decode_frontier(transitions:&[ExpandTransition])->Vec<ExpandRegion> {
        let mut out=Vec::new();for t in transitions {if t.processed {out.extend(t.children.clone());}else{out.push(t.parent.clone());}}out
    }
    #[test] fn successive_expansion_preserves_every_exception_exactly() {
        for length in [4,5,7,8] {for cutoff in [0,3,8] {
            let base=tiny(8);let cases=fixed_cases(&base,length);
            let expected:std::collections::BTreeMap<_,_>=cases.iter().filter(|(_,score)|*score>cutoff).cloned().collect();
            let table=exact_character_table(&cases,length,&base.alphabet);
            let mut frontier=vec![ExpandRegion{prefix:String::new(),upper:base.weights.iter().sum()}];
            let mut actual=std::collections::BTreeMap::new();
            for _ in 0..=length {
                if frontier.is_empty(){break;}
                let mut s=tiny(8);s.core_length=Some(length);s.cutoff=cutoff;s.incumbent=cutoff;s.character_bounds=table.clone();
                let (stats,transitions)=collect(&mut s,&frontier);
                assert_eq!(stats.retained,0);assert_eq!(transitions.len(),frontier.len());
                for t in &transitions {
                    assert_eq!(t.parent,frontier[t.id]);assert!(t.processed);
                    for c in &t.children {
                        assert!(c.prefix.starts_with(&t.parent.prefix)&&c.prefix.chars().count()==t.parent.prefix.chars().count()+1);
                        assert!(c.upper<=t.parent.upper&&c.upper>cutoff);
                        let exact=cases.iter().filter(|(q,_)|q.starts_with(&c.prefix)).map(|(_,n)|*n).max().unwrap_or(0);
                        assert!(c.upper>=exact);
                    }
                    for e in &t.exceptions {assert!(actual.insert(e.core.clone(),e.score).is_none());assert!(e.score>cutoff);}
                }
                let next=decode_frontier(&transitions);assert_eq!(next.len(),stats.output_regions);
                for (core,_) in &expected {
                    let count=next.iter().filter(|r|core.starts_with(&r.prefix)).count()+usize::from(actual.contains_key(core));
                    assert_eq!(count,1,"length{length} cutoff{cutoff} core{core}");
                }
                frontier=next;
            }
            assert!(frontier.is_empty());assert_eq!(actual,expected);
        }}
    }
    #[test] fn expired_pass_retains_every_parent_atomically() {
        let mut s=tiny(8);s.core_length=Some(7);s.seconds=1e-12;
        let regions=vec![ExpandRegion{prefix:"ab".into(),upper:19},ExpandRegion{prefix:"ba".into(),upper:19}];
        let(stats,transitions)=collect(&mut s,&regions);assert_eq!(stats.retained,2);assert_eq!(stats.processed,0);
        assert_eq!(decode_frontier(&transitions),regions);
        assert!(transitions.iter().all(|t|!t.processed&&t.children.is_empty()&&t.exceptions.is_empty()));
    }
    #[test] fn terminal_parents_emit_all_qualifying_leaves() {
        let base=tiny(8);let cases=fixed_cases(&base,7);let cutoff=3;
        let regions:Vec<_>=cases.iter().map(|(q,_)|ExpandRegion{prefix:q.clone(),upper:base.weights.iter().sum()}).collect();
        let mut s=tiny(8);s.core_length=Some(7);s.cutoff=cutoff;
        let(stats,transitions)=collect(&mut s,&regions);assert_eq!(stats.output_regions,0);
        let actual:std::collections::BTreeMap<_,_>=transitions.iter().flat_map(|t|t.exceptions.iter().map(|e|(e.core.clone(),e.score))).collect();
        let expected=cases.into_iter().filter(|(_,n)|*n>cutoff).collect();assert_eq!(actual,expected);
    }
    #[test] fn ignored_only_characters_are_enumerated_without_representative_loss() {
        let input=Input{targets:vec![InputTarget{text:"abca".into(),prompts:vec![0]},InputTarget{text:"abc\u{0436}".into(),prompts:vec![1]},InputTarget{text:"abc\u{03b2}".into(),prompts:vec![1]}],prompt_count:2,source_target_count:3};
        let mut s=Search::new(input,8,vec![1,0],0,0.).unwrap();s.core_length=Some(4);s.emit=false;
        let(_,transitions)=collect(&mut s,&[ExpandRegion{prefix:"abc".into(),upper:1}]);
        let cores:std::collections::BTreeSet<_>=transitions[0].exceptions.iter().map(|e|e.core.as_str()).collect();
        assert!(cores.contains("abc\u{0436}")&&cores.contains("abc\u{03b2}"));
        assert_eq!(cores.len(),s.alphabet.len());
    }
    #[test] fn malformed_or_overlapping_frontiers_rejected() {
        for text in ["61\t9\n6162\t9\n","61\t9\n61\t9\n","6A\t9\n","gg\t2\n"] {assert!(parse_expand_regions(text.as_bytes(),8).is_err());}
        assert!(parse_expand_regions(b"\t9\n",8).is_ok());
    }
}
