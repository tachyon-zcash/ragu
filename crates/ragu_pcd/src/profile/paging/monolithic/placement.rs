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

/// A candidate layout for one side of the wallet Fuse.
///
/// [`Plan::build`] is the only way to make one, and it holds the pages to
/// the sections they were packed from, so the fields are read-only.
pub struct Plan<F> {
    pages: Vec<Page<F>>,
    stages: BTreeMap<&'static str, Range<usize>>,
    moved: BTreeMap<&'static str, Range<usize>>,
}

impl<F> Plan<F> {
    /// Assigned pages, with their checked gate positions.
    pub fn pages(&self) -> &[Page<F>] {
        &self.pages
    }

    /// The single gate span assigned to each of the original stages.
    pub fn stages(&self) -> &BTreeMap<&'static str, Range<usize>> {
        &self.stages
    }

    /// The stages the plan moved, with the gates each has in the source
    /// circuits. Code that finds one of these stages by its type, as the
    /// verifier's stage readers do, has to read [`Self::stages`] instead.
    pub fn moved(&self) -> &BTreeMap<&'static str, Range<usize>> {
        &self.moved
    }
}

#[derive(Clone, Copy)]
struct Piece {
    section: usize,
    component: usize,
    gates: usize,
    stages: u16,
}

#[derive(Clone, Default)]
struct Bin {
    pieces: Vec<Piece>,
    gates: usize,
    stages: u16,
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

fn fits(bin: &Bin, item: Piece, stage_costs: &[usize]) -> bool {
    1 + bin.gates + item.gates + stage_costs[(bin.stages | item.stages) as usize] <= gate_limit()
}

fn add_small(mut bins: Vec<Bin>, pieces: &[Piece], costs: &[usize]) -> Option<Vec<Bin>> {
    for &piece in pieces {
        let best = bins
            .iter()
            .enumerate()
            .filter(|(_, bin)| fits(bin, piece, costs))
            .min_by_key(|(_, bin)| {
                let reserve = costs[(bin.stages | piece.stages) as usize];
                (
                    reserve - costs[bin.stages as usize],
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
        return add_small(bins.to_vec(), small, costs);
    };
    let mut choices: Vec<_> = bins
        .iter()
        .enumerate()
        .filter(|(_, bin)| fits(bin, piece, costs))
        .map(|(index, bin)| {
            (
                Reverse(bin.gates + piece.gates + costs[(bin.stages | piece.stages) as usize]),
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
    Error::Initialization(format!("monolithic Fuse: {reason}").into())
}

impl<F: Field> Plan<F> {
    /// Buckets the recorded components into `pages` without a carry stage.
    ///
    /// Each existing walk checkpoint gets a page. Other components can
    /// share that space. The search backtracks on the large components
    /// and packs the rest by stage reuse. A stage keeps its gates from the
    /// original circuits unless a page loads it beside a stage whose gates
    /// overlap them (see [`Self::moved`]). A pinned stage never moves.
    ///
    /// # Errors
    ///
    /// Returns an error if the sections disagree about a stage, if the
    /// search fails to place the components, including their stage
    /// dependencies and contiguous routines, if a pinned stage would have
    /// to move, or if the pages do not hold exactly the sections' relation.
    pub fn build(sections: &[Section<F>], pages: usize) -> Result<Self> {
        let mut sources = BTreeMap::new();
        let mut pinned = BTreeSet::new();
        for section in sections {
            for (name, span) in &section.stages {
                if sources
                    .insert(*name, span.clone())
                    .is_some_and(|previous| previous != *span)
                {
                    return Err(refuse("sections place a shared stage at different gates"));
                }
            }
            for name in &section.pinned {
                if !section.stages.iter().any(|(stage, _)| stage == name) {
                    return Err(refuse("a section pins a stage it does not have"));
                }
                pinned.insert(*name);
            }
        }
        let mut stages: Vec<_> = sources.into_iter().collect();
        stages.sort_by_key(|(name, span)| (span.start, *name));
        if stages.len() > u16::BITS as usize {
            return Err(refuse("more stages than the search tracks"));
        }
        let costs: Vec<usize> = (0..1usize << stages.len())
            .map(|mask| {
                stages
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| mask & (1 << index) != 0)
                    .map(|(_, (_, span))| span.len())
                    .sum()
            })
            .collect();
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
        other.sort_by_key(|item| Reverse((item.gates, costs[item.stages as usize])));
        let (large, small) = other.split_at(other.partition_point(|item| item.gates > 300));
        let bins = search(&mut bins, large, small, &costs)
            .ok_or_else(|| refuse("the recorded components did not fit"))?;
        let moved = place_stages(&mut stages, &pinned, &bins, sections)?;
        let pages = bins
            .into_iter()
            .map(|bin| place(bin, sections, &stages))
            .collect::<Result<Vec<_>>>()?;

        check_coverage(sections, &pages)?;
        Ok(Self {
            pages,
            stages: stages.into_iter().collect(),
            moved,
        })
    }
}

/// Assigns each stage its gates for the whole plan, and returns the stages
/// it moved with the gates they had.
///
/// Two stages collide when their source gates overlap and some page loads
/// both. The most stages that can keep their source gates do, every pinned
/// one among them, and the rest move past the ones that stayed.
fn place_stages<F>(
    stages: &mut [(&'static str, Range<usize>)],
    pinned: &BTreeSet<&'static str>,
    bins: &[Bin],
    sections: &[Section<F>],
) -> Result<BTreeMap<&'static str, Range<usize>>> {
    let collisions: Vec<u32> = (0..stages.len())
        .map(|i| {
            let overlaps = |j: usize| {
                let (first, second) = (&stages[i].1, &stages[j].1);
                first.start < second.end && second.start < first.end
            };
            let shares_a_page = |j: usize| {
                bins.iter()
                    .any(|bin| bin.stages & (1 << i) != 0 && bin.stages & (1 << j) != 0)
            };
            (0..stages.len())
                .filter(|&j| j != i && overlaps(j) && shares_a_page(j))
                .fold(0, |set, j| set | 1 << j)
        })
        .collect();
    let members = |set: u32| (0..stages.len()).filter(move |&i| set & (1 << i) != 0);
    let required = (0..stages.len())
        .filter(|&i| pinned.contains(stages[i].0))
        .fold(0, |set, i| set | 1 << i);
    // Ties go to the set keeping the most gates, then the earliest stages.
    let kept = (0..1u32 << stages.len())
        .filter(|&set| set & required == required)
        .filter(|&set| members(set).all(|i| collisions[i] & set == 0))
        .max_by_key(|&set| {
            let gates = members(set).map(|i| stages[i].1.len()).sum::<usize>();
            (set.count_ones(), gates, Reverse(set))
        })
        .ok_or_else(|| refuse("two pinned stages overlap on a page that loads both"))?;

    // Among the stages that move, place those that share a page with many
    // routine gates first. This leaves a contiguous suffix for those
    // routines.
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
    let mut order: Vec<_> = (0..stages.len())
        .filter(|&i| kept & (1 << i) == 0)
        .collect();
    order.sort_by_key(|&i| (deadlines[i], stages[i].1.start));
    let mut next = members(kept).map(|i| stages[i].1.end).max().unwrap_or(1);
    let mut moved = BTreeMap::new();
    for i in order {
        let (name, span) = &mut stages[i];
        let end = next + span.len();
        moved.insert(*name, core::mem::replace(span, next..end));
        next = end;
    }
    if next > gate_limit() {
        return Err(refuse("the shared stage layout exceeds the gate budget"));
    }
    Ok(moved)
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

/// Holds the pages to the sections they were packed from. Every local gate,
/// constraint and output of a section is on exactly one page, and each
/// placed form is its source form read at the page's gates.
fn check_coverage<F: Field>(sections: &[Section<F>], pages: &[Page<F>]) -> Result<()> {
    fn ensure(holds: bool, reason: &str) -> Result<()> {
        if holds { Ok(()) } else { Err(refuse(reason)) }
    }
    let mut gates = BTreeSet::new();
    let mut constraints = BTreeSet::new();
    let mut outputs = BTreeSet::new();
    for page in pages {
        let inverse: BTreeMap<_, _> = page
            .gates
            .iter()
            .map(|(&source, &target)| (target, source))
            .collect();
        ensure(
            inverse.len() == page.gates.len(),
            "a page places two gates on one row",
        )?;
        for &gate in page.gates.keys() {
            ensure(gates.insert(gate), "a local gate is on two pages")?;
        }
        let source_form = |id: usize, placed: &LinearForm<F>| -> Result<LinearForm<F>> {
            placed
                .iter()
                .map(|&(wire, coefficient)| {
                    let gate = (wire / 4) as usize;
                    let source = if gate == 0 {
                        0
                    } else if let Some(&(section, gate)) = inverse.get(&gate) {
                        ensure(section == id, "a form reads another section's gate")?;
                        gate
                    } else {
                        let (name, target) = page
                            .stages
                            .iter()
                            .find(|(_, span)| span.contains(&gate))
                            .ok_or_else(|| refuse("a form reads a gate its page does not hold"))?;
                        let (_, source) = sections[id]
                            .stages
                            .iter()
                            .find(|(stage, _)| stage == name)
                            .ok_or_else(|| refuse("a form reads a stage its section lacks"))?;
                        source.start + gate - target.start
                    };
                    Ok((4 * source as u32 + wire % 4, coefficient))
                })
                .collect()
        };
        for (&(id, index), placed) in &page.constraints {
            ensure(
                constraints.insert((id, index)),
                "a constraint is on two pages",
            )?;
            ensure(
                source_form(id, placed)? == sections[id].relation.constraints[index],
                "a placed constraint differs from its source",
            )?;
        }
        for (&(id, index), placed) in &page.outputs {
            ensure(outputs.insert((id, index)), "an output is on two pages")?;
            ensure(
                source_form(id, placed)? == sections[id].relation.outputs[index],
                "a placed output differs from its source",
            )?;
        }
    }
    for (id, section) in sections.iter().enumerate() {
        let relation = &section.relation;
        let mut local = relation.components.iter().flat_map(|part| &part.gates);
        ensure(
            local.all(|&gate| gates.remove(&(id, gate))),
            "a local gate is on no page",
        )?;
        ensure(
            (0..relation.constraints.len()).all(|index| constraints.remove(&(id, index))),
            "a constraint is on no page",
        )?;
        ensure(
            (0..relation.outputs.len()).all(|index| outputs.remove(&(id, index))),
            "an output is on no page",
        )?;
    }
    ensure(
        gates.is_empty() && constraints.is_empty() && outputs.is_empty(),
        "a page holds a gate, constraint or output of no section",
    )
}
