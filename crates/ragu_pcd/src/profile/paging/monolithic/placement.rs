use alloc::{
    collections::{BTreeMap, BTreeSet},
    format, vec,
    vec::Vec,
};
use core::{cmp::Reverse, ops::Range};

use ragu_circuits::{
    paging::LinearForm,
    polynomials::{Rank, WalletRank},
};
use ragu_core::{Error, Result};
use udon::field::Field;

use super::Section;

/// A page that reads only the stages its constraints name.
pub struct Page<F> {
    /// Stage polynomials the page loads, with their shared gate positions.
    pub stages: Vec<(&'static str, Range<usize>)>,
    /// Maps (section, original local gate) to its new position in this page.
    pub gates: BTreeMap<(usize, usize), usize>,
    /// Page constraints over the placed wires, keyed by (section, original index).
    pub constraints: BTreeMap<(usize, usize), LinearForm<F>>,
    /// Serialized output forms, keyed by (section, original position).
    pub outputs: BTreeMap<(usize, usize), LinearForm<F>>,
}

impl<F> Page<F> {
    /// Gates occupied by the local body, loaded stages, and SYSTEM gate.
    pub fn occupied(&self) -> usize {
        1 + self.gates.len()
            + self
                .stages
                .iter()
                .map(|(_, span)| span.len())
                .sum::<usize>()
    }
}

/// A candidate layout for a recorded relation at wallet rank.
pub struct Plan<F> {
    /// Assigned pages, with their checked gate positions.
    pub pages: Vec<Page<F>>,
    /// The single gate span assigned to each of the original stages.
    pub stages: BTreeMap<&'static str, Range<usize>>,
}

#[derive(Clone, Copy)]
struct Piece {
    section: usize,
    component: usize,
    gates: usize,
    stages: u64,
}

#[derive(Clone, Default)]
struct Bin {
    pieces: Vec<Piece>,
    gates: usize,
    stages: u64,
}

impl Bin {
    fn add(&mut self, item: Piece) {
        self.gates += item.gates;
        self.stages |= item.stages;
        self.pieces.push(item);
    }
}

fn gate_limit() -> usize {
    WalletRank::blind_gate()
}

fn stage_cost(mut stages: u64, widths: &[usize]) -> usize {
    let mut cost = 0;
    while stages != 0 {
        cost += widths[stages.trailing_zeros() as usize];
        stages &= stages - 1;
    }
    cost
}

fn fits(bin: &Bin, item: Piece, widths: &[usize]) -> bool {
    1 + bin.gates + item.gates + stage_cost(bin.stages | item.stages, widths) <= gate_limit()
}

fn add_greedily(mut bins: Vec<Bin>, pieces: &[Piece], costs: &[usize]) -> Option<Vec<Bin>> {
    for &piece in pieces {
        let best = bins
            .iter()
            .enumerate()
            .filter(|(_, bin)| fits(bin, piece, costs))
            .min_by_key(|(_, bin)| {
                let reserve = stage_cost(bin.stages | piece.stages, costs);
                (
                    stage_cost(piece.stages & !bin.stages, costs),
                    Reverse(bin.gates + piece.gates + reserve),
                )
            })
            .map(|(index, _)| index)?;
        bins[best].add(piece);
    }
    Some(bins)
}

fn search(bins: &mut [Bin], large: &[Piece], small: &[Piece], costs: &[usize]) -> Option<Vec<Bin>> {
    let Some((&piece, rest)) = large.split_first() else {
        return add_greedily(bins.to_vec(), small, costs);
    };
    let mut choices: Vec<_> = bins
        .iter()
        .enumerate()
        .filter(|(_, bin)| fits(bin, piece, costs))
        .map(|(index, bin)| {
            (
                Reverse(bin.gates + piece.gates + stage_cost(bin.stages | piece.stages, costs)),
                index,
            )
        })
        .collect();
    choices.sort_unstable();
    let mut tried = BTreeSet::new();
    for (_, index) in choices {
        let previous = (bins[index].gates, bins[index].stages);
        if tried.insert(previous) {
            bins[index].add(piece);
            if let Some(solution) = search(bins, rest, small, costs) {
                return Some(solution);
            }
            bins[index].pieces.pop();
            (bins[index].gates, bins[index].stages) = previous;
        }
    }
    None
}

fn refuse(reason: &str) -> Error {
    Error::Initialization(format!("selective-stage paging: {reason}").into())
}

impl<F: Field> Plan<F> {
    /// Buckets the recorded components into `pages` over their named stages.
    ///
    /// Each existing walk checkpoint gets a page. Other components can
    /// share that space. The search backtracks on the large components
    /// and packs the rest by stage reuse. The stage map relocates branches
    /// that occupied overlapping gate positions in the original circuits.
    ///
    /// # Errors
    ///
    /// Returns an error if the search fails to place the components,
    /// including their stage dependencies and contiguous routines.
    pub fn build(sections: &[Section<F>], pages: usize) -> Result<Self> {
        Self::pack(sections, pages, true)
    }

    pub(super) fn pack_greedily(sections: &[Section<F>], pages: usize) -> Result<Self> {
        Self::pack(sections, pages, false)
    }

    fn pack(sections: &[Section<F>], pages: usize, backtrack: bool) -> Result<Self> {
        let mut sources = BTreeMap::new();
        for section in sections {
            for (name, span) in &section.stages {
                if let Some(previous) = sources.insert(*name, span.clone()) {
                    assert_eq!(previous, *span, "shared stage {name}");
                }
            }
        }
        let mut stages: Vec<_> = sources.into_iter().collect();
        stages.sort_by_key(|(name, span)| (span.start, *name));
        assert!(stages.len() <= u64::BITS as usize);
        let costs: Vec<_> = stages.iter().map(|(_, span)| span.len()).collect();
        let mut bins = vec![Bin::default(); pages];
        let mut other = Vec::new();
        let mut walk = 0;
        for (section_index, section) in sections.iter().enumerate() {
            for (component_index, component) in section.relation.components.iter().enumerate() {
                let mask = component.stages.iter().fold(0, |mask, i| {
                    let name = section.stages[*i].0;
                    mask | 1 << stages.iter().position(|(stage, _)| *stage == name).unwrap()
                });
                let item = Piece {
                    section: section_index,
                    component: component_index,
                    gates: component.gates.len(),
                    stages: mask,
                };
                if section.step.is_some() {
                    let bin = bins
                        .get_mut(walk)
                        .ok_or_else(|| refuse("more walk steps than pages"))?;
                    if !fits(bin, item, &costs) {
                        return Err(refuse("one walk step exceeds the page budget"));
                    }
                    bin.add(item);
                } else {
                    other.push(item);
                }
            }
            if section.step.is_some() {
                walk += 1;
            }
        }
        other.sort_by_cached_key(|item| Reverse((item.gates, stage_cost(item.stages, &costs))));
        let bins = if backtrack {
            let (large, small) = other.split_at(other.partition_point(|item| item.gates > 300));
            search(&mut bins, large, small, &costs)
        } else {
            add_greedily(bins, &other, &costs)
        }
        .ok_or_else(|| refuse("the recorded components did not fit"))?;
        place_stages(&mut stages, &bins, sections)?;
        let pages = bins
            .into_iter()
            .map(|bin| place(bin, sections, &stages))
            .collect::<Result<Vec<_>>>()?;

        check_coverage(sections, &pages);
        Ok(Self {
            pages,
            stages: stages.into_iter().collect(),
        })
    }
}

fn place_stages<F>(
    stages: &mut [(&'static str, Range<usize>)],
    bins: &[Bin],
    sections: &[Section<F>],
) -> Result<()> {
    // Place stages that share a page with many routine gates first. This
    // leaves a contiguous suffix for those routines.
    let mut deadlines = vec![gate_limit(); stages.len()];
    for bin in bins {
        let routine_gates = bin
            .pieces
            .iter()
            .flat_map(|piece| {
                &sections[piece.section].relation.components[piece.component].routines
            })
            .map(Range::len)
            .sum::<usize>();
        for (i, deadline) in deadlines.iter_mut().enumerate() {
            if bin.stages & (1 << i) != 0 {
                *deadline = (*deadline).min(gate_limit() - routine_gates);
            }
        }
    }
    let mut order: Vec<_> = (0..stages.len()).collect();
    order.sort_by_key(|&i| (deadlines[i], stages[i].1.start));
    let mut next = 1;
    for i in order {
        let span = &mut stages[i].1;
        let end = next + span.len();
        *span = next..end;
        next = end;
    }
    if next > gate_limit() {
        return Err(refuse("the shared stage layout exceeds the gate budget"));
    }
    Ok(())
}

fn place<F: Field>(
    bin: Bin,
    sections: &[Section<F>],
    stages: &[(&'static str, Range<usize>)],
) -> Result<Page<F>> {
    let loaded: Vec<_> = stages
        .iter()
        .enumerate()
        .filter(|(i, _)| bin.stages & (1 << i) != 0)
        .map(|(_, stage)| stage.clone())
        .collect();
    let mut free = vec![true; gate_limit()];
    free[0] = false;
    for (_, span) in &loaded {
        for gate in span.clone() {
            assert!(core::mem::replace(&mut free[gate], false));
        }
    }

    // Routines keep their original order and contiguity. Other rows can
    // occupy holes left by stages the page does not load.
    let mut gates = BTreeMap::new();
    let mut routines: Vec<_> = bin
        .pieces
        .iter()
        .flat_map(|part| {
            sections[part.section].relation.components[part.component]
                .routines
                .iter()
                .map(|span| (part.section, span.clone()))
        })
        .collect();
    routines.sort_by_key(|(_, span)| Reverse(span.len()));
    for (section, span) in routines {
        let start = free
            .windows(span.len())
            .position(|run| run.iter().all(|&available| available))
            .ok_or_else(|| {
                refuse(&format!(
                    "no contiguous space for a {}-gate routine with stages {loaded:?}",
                    span.len()
                ))
            })?;
        for (old, new) in span.zip(start..) {
            assert!(gates.insert((section, old), new).is_none());
            free[new] = false;
        }
    }
    let mut vacant = free
        .iter()
        .enumerate()
        .filter_map(|(gate, &slot)| slot.then_some(gate));
    let mut page = Page {
        stages: loaded,
        gates,
        constraints: BTreeMap::new(),
        outputs: BTreeMap::new(),
    };
    for part in &bin.pieces {
        let component = &sections[part.section].relation.components[part.component];
        for &gate in &component.gates {
            if let alloc::collections::btree_map::Entry::Vacant(entry) =
                page.gates.entry((part.section, gate))
            {
                entry.insert(
                    vacant
                        .next()
                        .ok_or_else(|| refuse("no remaining space for a gate"))?,
                );
            }
        }
    }
    for part in bin.pieces {
        let section = &sections[part.section];
        let component = &section.relation.components[part.component];
        for &index in &component.constraints {
            let placed = page.remap(part.section, section, &section.relation.constraints[index])?;
            assert!(
                page.constraints
                    .insert((part.section, index), placed)
                    .is_none()
            );
        }
        for &index in &component.outputs {
            let placed = page.remap(part.section, section, &section.relation.outputs[index])?;
            assert!(page.outputs.insert((part.section, index), placed).is_none());
        }
    }
    // Registration reserves room for the ONE and registry tag constraints.
    if page.constraints.len() + page.outputs.len() + 1 >= WalletRank::num_coeffs() {
        return Err(refuse("a page exceeds the constraint budget"));
    }
    assert!(page.occupied() <= gate_limit());
    Ok(page)
}

impl<F: Field> Page<F> {
    fn remap(
        &self,
        id: usize,
        section: &Section<F>,
        form: &LinearForm<F>,
    ) -> Result<LinearForm<F>> {
        form.iter()
            .map(|&(wire, coefficient)| {
                let gate = (wire / 4) as usize;
                let placed = if gate == 0 {
                    0
                } else if let Some((name, source)) =
                    section.stages.iter().find(|(_, span)| span.contains(&gate))
                {
                    let (_, target) = self
                        .stages
                        .iter()
                        .find(|(stage, _)| stage == name)
                        .ok_or_else(|| refuse("a constraint needs an unloaded stage"))?;
                    target.start + gate - source.start
                } else {
                    *self
                        .gates
                        .get(&(id, gate))
                        .ok_or_else(|| refuse("a constraint reads another page's local gate"))?
                };
                Ok((4 * placed as u32 + wire % 4, coefficient))
            })
            .collect()
    }
}

fn check_coverage<F: Field>(sections: &[Section<F>], pages: &[Page<F>]) {
    let mut gates = BTreeSet::new();
    let mut constraints = BTreeSet::new();
    let mut outputs = BTreeSet::new();
    for page in pages {
        let inverse: BTreeMap<_, _> = page
            .gates
            .iter()
            .map(|(&source, &target)| (target, source))
            .collect();
        assert_eq!(inverse.len(), page.gates.len());
        for &gate in page.gates.keys() {
            assert!(gates.insert(gate));
        }
        let check_form = |id: usize, placed: &LinearForm<F>, original: &LinearForm<F>| {
            let mut recovered = Vec::new();
            for &(wire, coefficient) in placed {
                let gate = (wire / 4) as usize;
                let source = if gate == 0 {
                    0
                } else if let Some(&(section, gate)) = inverse.get(&gate) {
                    assert_eq!(section, id);
                    gate
                } else {
                    let (name, target) = page
                        .stages
                        .iter()
                        .find(|(_, span)| span.contains(&gate))
                        .unwrap();
                    let (_, source) = sections[id]
                        .stages
                        .iter()
                        .find(|(stage, _)| stage == name)
                        .unwrap();
                    source.start + gate - target.start
                };
                recovered.push((4 * source as u32 + wire % 4, coefficient));
            }
            assert_eq!(&recovered, original);
        };
        for (&(id, index), placed) in &page.constraints {
            assert!(constraints.insert((id, index)));
            check_form(id, placed, &sections[id].relation.constraints[index]);
        }
        for (&(id, index), placed) in &page.outputs {
            assert!(outputs.insert((id, index)));
            check_form(id, placed, &sections[id].relation.outputs[index]);
        }
    }
    for (id, section) in sections.iter().enumerate() {
        for component in &section.relation.components {
            for &gate in &component.gates {
                assert!(gates.remove(&(id, gate)));
            }
        }
        for index in 0..section.relation.constraints.len() {
            assert!(constraints.remove(&(id, index)));
        }
        for index in 0..section.relation.outputs.len() {
            assert!(outputs.remove(&(id, index)));
        }
    }
    assert!(gates.is_empty() && constraints.is_empty() && outputs.is_empty());
}
