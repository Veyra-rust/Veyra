use crate::{
    Result,
    analysis::{Block, checkpoint},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Properties {
    pub dominators: BTreeMap<u64, Option<u64>>,
    pub post_dominators: BTreeMap<u64, Option<u64>>,
    pub loops: Vec<NaturalLoop>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NaturalLoop {
    pub header: u64,
    pub latch: u64,
    pub members: Vec<u64>,
}
fn reverse(edges: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let mut preds = vec![vec![]; edges.len()];
    for (i, succ) in edges.iter().enumerate() {
        for &s in succ {
            preds[s].push(i)
        }
    }
    preds
}
/// Cooper-Harvey-Kennedy immediate dominators using iterative DFS and reverse postorder.
fn idoms(edges: &[Vec<usize>], preds: &[Vec<usize>], entry: usize) -> Result<Vec<Option<usize>>> {
    let mut order = vec![];
    let mut seen = vec![false; edges.len()];
    let mut stack = vec![(entry, false)];
    while let Some((n, done)) = stack.pop() {
        if done {
            order.push(n)
        } else if !seen[n] {
            seen[n] = true;
            stack.push((n, true));
            stack.extend(edges[n].iter().rev().map(|s| (*s, false)))
        }
    }
    order.reverse();
    let mut rank = vec![0; edges.len()];
    for (i, &n) in order.iter().enumerate() {
        rank[n] = i
    }
    let mut dom = vec![None; edges.len()];
    dom[entry] = Some(entry);
    loop {
        checkpoint()?;
        let mut changed = false;
        for &n in &order[1..] {
            let mut known = preds[n].iter().copied().filter(|&p| dom[p].is_some());
            let Some(mut d) = known.next() else { continue };
            for mut p in known {
                while p != d {
                    while rank[p] > rank[d] {
                        p = dom[p].unwrap()
                    }
                    while rank[d] > rank[p] {
                        d = dom[d].unwrap()
                    }
                }
            }
            if dom[n] != Some(d) {
                dom[n] = Some(d);
                changed = true
            }
        }
        if !changed {
            break;
        }
    }
    Ok(dom)
}
pub fn properties(blocks: &[Block]) -> Result<Properties> {
    if blocks.is_empty() {
        return Ok(Properties::default());
    }
    let index = blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.address, i))
        .collect::<BTreeMap<_, _>>();
    let exit = blocks.len();
    let mut edges = vec![vec![]; exit + 1];
    for (i, b) in blocks.iter().enumerate() {
        for e in &b.edges {
            let dst = e
                .target
                .filter(|_| e.local)
                .and_then(|a| index.get(&a).copied())
                .unwrap_or(exit);
            if !edges[i].contains(&dst) {
                edges[i].push(dst)
            }
        }
        if edges[i].is_empty() {
            edges[i].push(exit)
        }
    }
    let preds = reverse(&edges);
    let dom = idoms(&edges, &preds, 0)?;
    let post = idoms(&preds, &edges, exit)?;
    let mut out = Properties::default();
    // DFS intervals give constant-time dominance queries for every possible back edge.
    let mut children = vec![vec![]; dom.len()];
    for (n, parent) in dom.iter().enumerate() {
        if let Some(parent) = parent
            && n != *parent
        {
            children[*parent].push(n)
        }
    }
    let mut intervals = vec![(0usize, 0usize); dom.len()];
    let mut stack = vec![(0usize, false)];
    let mut tick = 0;
    while let Some((n, leaving)) = stack.pop() {
        tick += 1;
        if leaving {
            intervals[n].1 = tick
        } else {
            intervals[n].0 = tick;
            stack.push((n, true));
            stack.extend(children[n].iter().map(|c| (*c, false)));
        }
    }
    let mut loop_work = 0usize;
    for (i, b) in blocks.iter().enumerate() {
        let addr = |p: Option<usize>| {
            p.filter(|&j| j != exit && j != i)
                .map(|j| blocks[j].address)
        };
        out.dominators.insert(b.address, addr(dom[i]));
        out.post_dominators.insert(b.address, addr(post[i]));
        for &h in &edges[i] {
            if h == exit {
                continue;
            }
            if intervals[h].0 > intervals[i].0 || intervals[i].1 > intervals[h].1 {
                continue;
            }
            let mut members = BTreeSet::from([h]);
            let mut queue = vec![i];
            while let Some(n) = queue.pop() {
                if members.insert(n) {
                    queue.extend(&preds[n]);
                }
            }
            loop_work += members.len();
            if loop_work > 1_000_000 {
                return Err("loop membership limit exceeded".into());
            }
            out.loops.push(NaturalLoop {
                header: blocks[h].address,
                latch: b.address,
                members: members.into_iter().map(|j| blocks[j].address).collect(),
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::Edge;
    fn block(address: u64, targets: &[u64]) -> Block {
        Block {
            address,
            instructions: vec![],
            jump_table: None,
            edges: targets
                .iter()
                .map(|&a| Edge {
                    kind: "jump".into(),
                    target: Some(a),
                    local: true,
                })
                .collect(),
        }
    }
    #[test]
    fn divergent_paths_share_a_virtual_exit() {
        let g = properties(&[block(0, &[1, 2]), block(1, &[]), block(2, &[])]).unwrap();
        assert_eq!(g.post_dominators[&0], None);
        assert_eq!(g.dominators[&2], Some(0));
    }
    #[test]
    fn infinite_loop_has_no_exiting_postdominator() {
        let g = properties(&[block(0, &[1]), block(1, &[1])]).unwrap();
        assert_eq!(g.post_dominators[&1], None);
        assert_eq!(g.loops[0].members, [1]);
    }
}
