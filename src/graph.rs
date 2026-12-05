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
    pub irreducible_regions: Vec<IrreducibleRegion>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NaturalLoop {
    pub header: u64,
    pub latch: u64,
    pub members: Vec<u64>,
}
/// Strongly connected blocks that still form a cycle after removing natural back edges.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IrreducibleRegion {
    pub members: Vec<u64>,
    pub entries: Vec<u64>,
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
fn postorder(edges: &[Vec<usize>], entry: usize) -> Vec<usize> {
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
    order
}

/// Cooper-Harvey-Kennedy immediate dominators using iterative DFS and reverse postorder.
fn idoms(edges: &[Vec<usize>], preds: &[Vec<usize>], entry: usize) -> Result<Vec<Option<usize>>> {
    let mut order = postorder(edges, entry);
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
/// Removing edges to dominating ancestors leaves a DAG in a reducible flow graph.
/// Find the remaining cyclic cores using two iterative DFS passes. Only report
/// reachable local blocks. The synthetic exit has no successors.
fn irreducible_regions(
    blocks: &[Block],
    edges: &[Vec<usize>],
    preds: &[Vec<usize>],
    intervals: &[(usize, usize)],
) -> Result<Vec<IrreducibleRegion>> {
    let mut forward = vec![Vec::new(); blocks.len()];
    for (src, targets) in edges.iter().take(blocks.len()).enumerate() {
        for &dst in targets {
            if dst < blocks.len() && !dominates(intervals, dst, src) {
                forward[src].push(dst);
            }
        }
    }
    // Removing a back edge preserves reachability via the DFS tree.
    let order = postorder(&forward, 0);
    let backward = reverse(&forward);
    let mut assigned = vec![usize::MAX; blocks.len()];
    let mut regions = Vec::new();
    for &root in order.iter().rev() {
        if assigned[root] != usize::MAX {
            continue;
        }
        checkpoint()?;
        assigned[root] = root;
        let mut members = vec![root];
        let mut pos = 0;
        while pos < members.len() {
            let node = members[pos];
            pos += 1;
            for &src in &backward[node] {
                if assigned[src] == usize::MAX && intervals[src].0 != 0 {
                    assigned[src] = root;
                    members.push(src);
                }
            }
        }
        if members.len() > 1 {
            members.sort_unstable_by_key(|&n| blocks[n].address);
            let entries = members
                .iter()
                .copied()
                .filter(|&n| {
                    n == 0
                        || preds[n]
                            .iter()
                            .any(|&src| intervals[src].0 != 0 && assigned[src] != root)
                })
                .map(|n| blocks[n].address)
                .collect();
            regions.push(IrreducibleRegion {
                entries,
                members: members.into_iter().map(|n| blocks[n].address).collect(),
            });
        }
    }
    regions.sort_unstable_by_key(|r| r.members[0]);
    Ok(regions)
}

fn dominates(intervals: &[(usize, usize)], ancestor: usize, node: usize) -> bool {
    intervals[ancestor].0 != 0
        && intervals[ancestor].0 <= intervals[node].0
        && intervals[node].1 <= intervals[ancestor].1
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
    // An acyclic graph has no regions. Avoid allocating two more adjacency lists
    // for straight-line functions, including the common single-block leaf.
    if blocks.len() > 1
        && edges[..exit]
            .iter()
            .enumerate()
            .any(|(i, tos)| tos.iter().any(|&j| j < i && !dominates(&intervals, j, i)))
    {
        out.irreducible_regions = irreducible_regions(blocks, &edges, &preds, &intervals)?;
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
            if !dominates(&intervals, h, i) {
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
                    target_expression: None,
                    kind: "jump".into(),
                    target: Some(a),
                    local: true,
                })
                .collect(),
        }
    }
    #[test]
    fn separates_irreducible_cycles_from_natural_back_edges() {
        let g = properties(&[
            block(0, &[1, 2]),
            block(1, &[2]),
            block(2, &[1, 0, 3]),
            block(3, &[]),
        ])
        .unwrap();
        assert_eq!(g.irreducible_regions.len(), 1);
        assert_eq!(g.irreducible_regions[0].members, [1, 2]);
        assert_eq!(g.irreducible_regions[0].entries, [1, 2]);
        assert_eq!(g.loops[0].header, 0);
        let reducible = properties(&[
            block(0, &[1]),
            block(1, &[2, 3]),
            block(2, &[1, 0]),
            block(3, &[]),
        ])
        .unwrap();
        assert!(reducible.irreducible_regions.is_empty());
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
