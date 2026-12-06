use crate::{
    Result,
    analysis::{self, Function, Reference},
    arm::Mode,
    components::Components,
    image::{Image, LoadOptions},
    ir::{self, Program},
    project::ProjectStore,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
const GRAPH: &str = if cfg!(feature = "legacy-capstone") {
    "cfg-18-legacy"
} else {
    "cfg-18-opstone"
};
const IR: &str = "ir-23";
const INDEX: &str = "index-8";
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Found {
    pub address: u64,
    pub name: String,
    pub evidence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arm_mode: Option<Mode>,
    pub instructions: usize,
    pub complete: bool,
    pub diagnostics: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Link {
    pub function: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_mode: Option<Mode>,
    #[serde(flatten)]
    pub reference: Reference,
}
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct Index {
    pub functions: Vec<Found>,
    pub references: Vec<Link>,
    by_target: BTreeMap<u64, Vec<usize>>,
    by_symbol: BTreeMap<String, Vec<usize>>,
}
pub struct Engine {
    pub image: Image,
    pub project: Option<Box<dyn ProjectStore>>,
    pub components: Components,
    pub names: BTreeMap<u64, String>,
    pub comments: BTreeMap<u64, String>,
    pub hits: u64,
    pub misses: u64,
}
impl Engine {
    pub fn open(path: &Path, o: &LoadOptions, db: Option<&Path>) -> Result<Self> {
        Self::with_components(path, o, db, Components::default())
    }
    pub fn with_components(
        path: &Path,
        o: &LoadOptions,
        db: Option<&Path>,
        components: Components,
    ) -> Result<Self> {
        Self::with_input_mode(path, o, db, components, crate::image::InputMode::Mapped)
    }
    pub fn with_input_mode(
        path: &Path,
        o: &LoadOptions,
        db: Option<&Path>,
        components: Components,
        mode: crate::image::InputMode,
    ) -> Result<Self> {
        let map = crate::image::map_file(path, mode)?;
        let mut project = db
            .map(|p| {
                let digest = crate::image::project_digest(&map)?;
                let old_id = |arch: Option<&str>| format!("{digest}/{arch:?}/{}/{}", o.raw, o.base);
                if !o.raw
                    && let Some(rows) = crate::image::universal::directory(&map)?
                        .or_else(|| crate::image::universal::thin(&map).map(|s| vec![s]))
                {
                    let selected = crate::image::universal::select(&rows, o)?;
                    let index = selected.index.unwrap();
                    let thumb = o.arch.as_deref() == Some("thumb");
                    let id = format!(
                        "{digest}/macho-slice/{index}/{}",
                        if thumb { "thumb" } else { "native" }
                    );
                    let mut store = (components.storage)(p, id)?;
                    let mut aliases = Vec::new();
                    if index == 0 && !thumb {
                        aliases.push(old_id(None));
                    }
                    if rows.iter().position(|s| s.arch == selected.arch) == Some(index) && !thumb {
                        aliases.push(old_id(Some(&selected.arch)));
                    }
                    if thumb && rows.len() == 1 {
                        aliases.push(old_id(Some("thumb")));
                    }
                    store.adopt_annotations(&aliases)?;
                    Ok(store)
                } else {
                    if o.slice.is_some() {
                        return Err("--slice requires Mach-O input".into());
                    }
                    (components.storage)(p, old_id(o.arch.as_deref()))
                }
            })
            .transpose()?;
        let cached = project
            .as_ref()
            .map(|p| p.read("loader-6", &components.revision))
            .transpose()?
            .flatten()
            .and_then(|v| serde_json::from_slice::<crate::image::Layout>(&v).ok());
        let warm = cached.is_some();
        let image = if let Some(l) = cached {
            Image::from_layout(l, map)?
        } else {
            let i = components.loader.load(map, o)?;
            if let Some(p) = &mut project {
                p.remember(&i.header)?;
                p.write(
                    "loader-6",
                    &components.revision,
                    &serde_json::to_vec(i.layout())?,
                )?
            }
            i
        };
        let mut s = Self {
            image,
            components,
            project,
            names: BTreeMap::new(),
            comments: BTreeMap::new(),
            hits: u64::from(warm),
            misses: u64::from(!warm),
        };
        if let Some(p) = &s.project {
            s.names = p.annotations("name")?;
            s.comments = p.annotations("comment")?;
        }
        Ok(s)
    }
    pub fn resolve(&self, s: &str) -> Result<u64> {
        if let Some((&a, _)) = self.names.iter().find(|(_, n)| n.as_str() == s) {
            Ok(a)
        } else if let Some(v) = s
            .strip_prefix("sub_")
            .and_then(|n| u64::from_str_radix(n, 16).ok())
        {
            Ok(v)
        } else {
            self.image.resolve(s)
        }
    }
    pub fn name(&self, a: u64) -> String {
        self.names
            .get(&a)
            .cloned()
            .or_else(|| self.image.name(a).map(str::to_owned))
            .unwrap_or_else(|| format!("sub_{a:x}"))
    }
    pub fn annotate(&mut self, a: u64, kind: &str, value: &str) -> Result<()> {
        if value.is_empty() || value.len() > 8192 {
            return Err("annotation must contain 1 to 8192 bytes".into());
        }
        if kind == "name"
            && (value.chars().any(char::is_whitespace)
                || self.image.resolve(value).is_ok_and(|other| other != a))
        {
            return Err("ambiguous or invalid name".into());
        }
        if let Some(p) = &mut self.project {
            p.annotate(a, kind, value)?
        }
        if kind == "name" {
            self.names.insert(a, value.into());
        } else {
            self.comments.insert(a, value.into());
        }
        Ok(())
    }
    fn cached<T: DeserializeOwned>(&mut self, stage: &str, key: &str) -> Result<Option<T>> {
        if let Some(s) = &self.project
            && let Some(bytes) = s.read(stage, &format!("{}/{key}", self.components.revision))?
            && let Ok(v) = serde_json::from_slice(&bytes)
        {
            self.hits += 1;
            return Ok(Some(v));
        }
        self.misses += 1;
        Ok(None)
    }
    fn save<T: Serialize>(&mut self, stage: &str, key: &str, value: &T) -> Result<()> {
        if let Some(s) = &mut self.project {
            s.write(
                stage,
                &format!("{}/{key}", self.components.revision),
                &serde_json::to_vec(value)?,
            )?
        }
        Ok(())
    }
    pub fn function(&mut self, a: u64, limit: usize) -> Result<Function> {
        let mut mode = Mode::from_arch(crate::decode::architecture(&self.image, a));
        if mode.is_some()
            && !self.image.starts.contains_key(&a)
            && self
                .image
                .arm_region(a)
                .is_none_or(|r| !r.mapping && r.start != a)
        {
            // A stripped BLX destination can have a different ISA from the image entry.
            let index = self.index(limit, 1)?;
            let mut evidence = index
                .functions
                .iter()
                .filter(|f| f.address == a && f.instructions != 0)
                .filter_map(|f| f.arm_mode);
            if let Some(first) = evidence.next() {
                if evidence.any(|other| other != first) {
                    return Err(format!("conflicting ARM and Thumb call evidence at {a:#x}").into());
                }
                mode = Some(first);
            }
        }
        let key = graph_key(a, limit, mode);
        if let Some(f) = self.cached(GRAPH, &key)? {
            return Ok(f);
        }
        let f = self.components.analyze_as(
            &self.image,
            a,
            limit,
            mode.and_then(Mode::arch).unwrap_or(&self.image.header.arch),
        )?;
        self.save(GRAPH, &key, &f)?;
        Ok(f)
    }
    pub fn ir(&mut self, f: &Function, limit: usize, opt: bool) -> Result<Program> {
        self.ir_with_debug(f, limit, opt, None)
    }
    pub(crate) fn ir_with_debug(
        &mut self,
        f: &Function,
        limit: usize,
        opt: bool,
        debug: Option<&Image>,
    ) -> Result<Program> {
        let identity = if self.project.is_some() {
            debug.map_or("embedded", Image::digest)
        } else {
            ""
        };
        let key = format!("{:x}/{}/{limit}/{opt}/{GRAPH}/{identity}", f.entry, f.arch);
        if let Some(p) = self.cached(IR, &key)? {
            return Ok(p);
        }
        let abi = (self.components.convention)(&f.arch, &self.image.header.format);
        let interfaces = if self.image.header.format == "MachO"
            && matches!(f.arch.as_str(), "arm64" | "arm64e")
        {
            crate::calls::recover(self, f, limit, debug, abi)?
        } else {
            Default::default()
        };
        let mut p = ir::lift_with_calls(f, abi, self.components.lifter.as_ref(), &interfaces)?;
        if let Some(evidence) = &mut p.return_evidence
            && let Some(source) = &mut evidence.declaration_provenance
        {
            source.push_str(if debug.is_some() {
                " (matched debug companion)"
            } else {
                " (embedded DWARF)"
            });
        }
        if opt {
            for pass in &self.components.passes {
                pass.run(&mut p)
            }
        }
        self.save(IR, &key, &p)?;
        Ok(p)
    }
    pub fn xrefs(
        &mut self,
        target: Option<u64>,
        symbol: Option<&str>,
        limit: usize,
        workers: usize,
    ) -> Result<Vec<Link>> {
        let key = serde_json::to_string(&(GRAPH, INDEX, limit, target, symbol))?;
        if let Some(rows) = self.cached("xrefs-1", &key)? {
            return Ok(rows);
        }
        let index = self.index(limit, workers)?;
        let mut found = BTreeSet::new();
        if let Some(ids) = target.and_then(|a| index.by_target.get(&a)) {
            found.extend(ids.iter().copied())
        }
        if let Some(ids) = symbol.and_then(|s| index.by_symbol.get(s)) {
            found.extend(ids.iter().copied())
        }
        let rows = found
            .into_iter()
            .map(|i| index.references[i].clone())
            .collect::<Vec<_>>();
        self.save("xrefs-1", &key, &rows)?;
        Ok(rows)
    }
    pub fn index(&mut self, limit: usize, workers: usize) -> Result<Index> {
        if workers == 0 || workers > 128 || limit == 0 || limit > 100000 {
            return Err("index limits out of range".into());
        }
        let key = format!("{limit}/{GRAPH}");
        if let Some(i) = self.cached(INDEX, &key)? {
            return Ok(i);
        }
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()?;
        let mut pending = self
            .image
            .starts
            .iter()
            .map(|(&a, evidence)| {
                (
                    (
                        a,
                        Mode::from_arch(crate::decode::architecture(&self.image, a)),
                    ),
                    evidence.clone(),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let mut done = BTreeSet::new();
        let mut index = Index::default();
        while !pending.is_empty() {
            analysis::checkpoint()?;
            let batch = (0..(workers * 4).clamp(32, 128).min((262144 / limit).max(1)))
                .filter_map(|_| pending.pop_first())
                .collect::<Vec<_>>();
            let mut jobs = vec![];
            let mut results = vec![];
            for (a, ev) in batch {
                if !done.insert(a) {
                    continue;
                }
                if done.len() > 100000 {
                    return Err("function index limit reached".into());
                }
                let k = graph_key(a.0, limit, a.1);
                if let Some(f) = self.cached::<Function>(GRAPH, &k)? {
                    results.push((a, ev, Ok(f)))
                } else {
                    jobs.push((a, ev))
                }
            }
            let image = &self.image;
            let components = &self.components;
            let new = pool.install(|| {
                jobs.into_par_iter()
                    .map(|(a, ev)| {
                        (
                            a,
                            ev,
                            components.analyze_as(
                                image,
                                a.0,
                                limit,
                                a.1.and_then(Mode::arch).unwrap_or(&image.header.arch),
                            ),
                        )
                    })
                    .collect::<Vec<_>>()
            });
            if let Some(p) = &mut self.project {
                let mut batch = Vec::new();
                let mut size = 0;
                for (a, _, result) in &new {
                    if let Ok(f) = result {
                        let data = serde_json::to_vec(f)?;
                        size += data.len();
                        batch.push((
                            format!(
                                "{}/{}",
                                self.components.revision,
                                graph_key(a.0, limit, a.1)
                            ),
                            data,
                        ));
                        if size >= 8 << 20 {
                            flush(p.as_mut(), &batch)?;
                            batch.clear();
                            size = 0
                        }
                    }
                }
                if !batch.is_empty() {
                    flush(p.as_mut(), &batch)?
                }
            }
            results.extend(new);
            for ((a, mode), evidence, result) in results {
                let (count, diagnostics) = match result {
                    Ok(f) => {
                        for r in f.references {
                            if r.kind == "call"
                                && r.import_stub.is_none()
                                && r.objc_dispatch.is_none()
                                && let Some(t) = r.to.filter(|&t| {
                                    self.image.code(t).is_some()
                                        && !done.contains(&(t, r.target_mode))
                                })
                            {
                                pending
                                    .entry((t, r.target_mode))
                                    .or_insert_with(|| "direct call (inferred)".into());
                            }
                            crate::bounded(index.references.len())?;
                            index.references.push(Link {
                                function: a,
                                function_mode: mode,
                                reference: r,
                            });
                        }
                        (
                            f.blocks.iter().map(|b| b.instructions.len()).sum(),
                            f.diagnostics,
                        )
                    }
                    Err(e) => (0, vec![e.to_string()]),
                };
                index.functions.push(Found {
                    address: a,
                    name: self
                        .image
                        .name(a)
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("sub_{a:x}")),
                    evidence,
                    arm_mode: mode,
                    instructions: count,
                    complete: diagnostics.is_empty(),
                    diagnostics,
                })
            }
        }
        analysis::checkpoint()?;
        index.functions.sort_by_key(|f| (f.address, f.arm_mode));
        index.references.sort_by_key(|r| {
            (
                r.function,
                r.function_mode,
                r.reference.from,
                r.reference.to,
            )
        });
        for (i, link) in index.references.iter().enumerate() {
            if let Some(a) = link.reference.to {
                index.by_target.entry(a).or_default().push(i)
            }
            if let Some(s) = &link.reference.symbol {
                index.by_symbol.entry(s.clone()).or_default().push(i)
            }
        }
        self.save(INDEX, &key, &index)?;
        Ok(index)
    }
}

fn graph_key(address: u64, limit: usize, mode: Option<Mode>) -> String {
    match mode.and_then(Mode::arch) {
        Some(arch) => format!("{address:x}/{limit}/{arch}"),
        None => format!("{address:x}/{limit}"),
    }
}

fn flush(project: &mut dyn ProjectStore, batch: &[(String, Vec<u8>)]) -> Result<()> {
    let views = batch
        .iter()
        .map(|(key, data)| (key.as_str(), data.as_slice()))
        .collect::<Vec<_>>();
    project.write_batch(GRAPH, &views)
}
