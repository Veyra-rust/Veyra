//! Statically registered extensions. Each decoder instance belongs to one traversal.
use crate::{
    Result,
    analysis::{self, Function},
    decode::{self, Decoder},
    image::{FileLoader, Image, Loader},
    ir::{Abi, DeadCode, Lifter, NormalizeFlow, Pass, ScalarLifter, Simplify},
    metadata::MetadataParser,
    project::{Project, ProjectStore},
    render::{CLike, Renderer},
};
use std::{collections::BTreeMap, path::Path};

pub type DecoderFactory = fn(&str, bool) -> Result<Box<dyn Decoder>>;
pub type StorageFactory = fn(&Path, String) -> Result<Box<dyn ProjectStore>>;
pub struct Components {
    /// Change this when installing passes or backends with different semantics.
    pub revision: String,
    pub loader: Box<dyn Loader + Send + Sync>,
    pub decoders: BTreeMap<String, DecoderFactory>,
    pub lifter: Box<dyn Lifter + Send + Sync>,
    pub convention: fn(&str, &str) -> Abi,
    pub passes: Vec<Box<dyn Pass + Send + Sync>>,
    pub metadata: BTreeMap<String, Box<dyn MetadataParser + Send + Sync>>,
    pub renderer: Box<dyn Renderer + Send + Sync>,
    pub storage: StorageFactory,
}
impl Default for Components {
    fn default() -> Self {
        let mut decoders: BTreeMap<String, DecoderFactory> = BTreeMap::new();
        for arch in ["arm64", "arm64e"] {
            decoders.insert(arch.into(), decode::builtin);
        }
        #[cfg(feature = "legacy-capstone")]
        for arch in ["arm32", "thumb", "x86", "x86-64"] {
            decoders.insert(arch.into(), decode::builtin);
        }
        Self {
            revision: "builtins-1".into(),
            loader: Box::new(FileLoader),
            decoders,
            lifter: Box::new(ScalarLifter),
            convention: Abi::select,
            passes: vec![
                Box::new(Simplify),
                Box::new(NormalizeFlow),
                Box::new(DeadCode),
            ],
            metadata: BTreeMap::new(),
            renderer: Box::new(CLike),
            storage: |path, id| Ok(Box::new(Project::open(path, id)?)),
        }
    }
}
impl Components {
    pub fn decoder<'a>(&self, image: &'a Image, entry: u64) -> Result<Box<dyn Decoder + 'a>> {
        if matches!(image.header.arch.as_str(), "arm32" | "thumb") {
            return Ok(Box::new(crate::arm::ImageDecoder::open(
                image,
                entry,
                self.decoders.get("arm32").copied(),
                self.decoders.get("thumb").copied(),
            )?));
        }
        let arch = decode::architecture(image, entry);
        let factory = self
            .decoders
            .get(arch)
            .ok_or_else(|| format!("no decoder for {arch}"))?;
        factory(arch, image.code_big_endian)
    }
    pub fn analyze(&self, image: &Image, entry: u64, limit: usize) -> Result<Function> {
        self.analyze_as(image, entry, limit, decode::architecture(image, entry))
    }
    pub(crate) fn analyze_as(
        &self,
        image: &Image,
        entry: u64,
        limit: usize,
        arch: &str,
    ) -> Result<Function> {
        let mut d = self.decoder(image, entry)?;
        analysis::traverse(d.as_mut(), image, entry, limit, arch)
    }
}
