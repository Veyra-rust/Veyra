//! Linked DWARF sections borrowed from the image or backed by bounded decompression.
use crate::{Result, image::Image};
use gimli::{Dwarf, EndianReader, RunTimeEndian};
use object::{CompressionFormat, Object, ObjectSection};
use std::{borrow::Cow, io::Read, ops::Deref, rc::Rc};

#[derive(Clone, Debug)]
pub(crate) enum Bytes<'a> {
    Mapped(&'a [u8]),
    Expanded(Rc<Vec<u8>>),
}
impl Deref for Bytes<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Mapped(data) => data,
            Self::Expanded(data) => data,
        }
    }
}
// Both variants retain the same immutable allocation across moves and clones.
unsafe impl gimli::StableDeref for Bytes<'_> {}
unsafe impl gimli::CloneStableDeref for Bytes<'_> {}

pub(crate) type Reader<'a> = EndianReader<RunTimeEndian, Bytes<'a>>;

pub(crate) fn load(image: &Image) -> Result<Dwarf<Reader<'_>>> {
    let file = image.object()?;
    let endian = if image.header.big_endian {
        RunTimeEndian::Big
    } else {
        RunTimeEndian::Little
    };
    let mut expanded = 0u64;
    Dwarf::load(|id| {
        crate::analysis::checkpoint()?;
        let Some(section) = file.section_by_name(id.name()) else {
            return Ok(EndianReader::new(Bytes::Mapped(&[]), endian));
        };
        let data = section.compressed_data()?;
        if data.format != CompressionFormat::None {
            expanded = expanded
                .checked_add(data.uncompressed_size)
                .ok_or("debug section size overflow")?;
            if data.uncompressed_size > 128 << 20 || expanded > 512 << 20 {
                return Err("compressed DWARF exceeds the expansion limit".into());
            }
        }
        let bytes = if data.format == CompressionFormat::Zstandard {
            let mut decoder =
                ruzstd::decoding::StreamingDecoder::new_with_max_window_size(data.data, 32 << 20)?;
            let mut output = vec![0; usize::try_from(data.uncompressed_size)?];
            for chunk in output.chunks_mut(1 << 20) {
                crate::analysis::checkpoint()?;
                decoder.read_exact(chunk)?;
            }
            if decoder.read(&mut [0])? != 0 || !decoder.into_inner().is_empty() {
                return Err("invalid zstd debug section length".into());
            }
            Bytes::Expanded(Rc::new(output))
        } else {
            match data.decompress()? {
                Cow::Borrowed(bytes) => Bytes::Mapped(bytes),
                Cow::Owned(bytes) => Bytes::Expanded(Rc::new(bytes)),
            }
        };
        Ok(EndianReader::new(bytes, endian))
    })
}
