//! Offline transfer of a verified suffix between independently signed witnesses.
//! The destination never receives the source key or the source site's MACs.
use super::{advance, check_dir, file, invalid, seal, Witness};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, PermissionsExt};
use std::path::Path;

fn parse_pin(pin: &str) -> io::Result<(u64, [u8; 32])> {
    let (number, text) = pin.split_once(':').ok_or_else(invalid)?;
    let seq: u64 = number.parse().map_err(|_| invalid())?;
    let mut head = [0; 32];
    hex::decode_to_slice(text, &mut head).map_err(|_| invalid())?;
    if seq.to_string() != number || hex::encode(head) != text || seq > u64::MAX / 104 {
        return Err(invalid());
    }
    Ok((seq, head))
}

fn output_parent(source: &Path, dest: &Path) -> io::Result<File> {
    let parent = dest.parent().ok_or_else(invalid)?;
    check_dir(parent)?;
    if parent.canonicalize()?.starts_with(source.canonicalize()?) {
        return Err(invalid());
    }
    File::open(parent)
}

impl Witness {
    /// Hold the exclusive witness lock through validation and export.
    pub fn export_tail(root: &Path, base: &str, target: &str, path: &Path) -> io::Result<()> {
        let mut current = Self::open(root)?;
        let (from, before) = parse_pin(base)?;
        if from >= current.seq || parse_pin(target)? != (current.seq, current.head) {
            return Err(invalid());
        }
        let mut actual = [0; 32];
        if from > 0 {
            current
                .log
                .read_exact_at(&mut actual, (from - 1) * 104 + 40)?;
        }
        if actual != before {
            return Err(invalid());
        }
        let parent = output_parent(root, path)?;
        current.log.seek(SeekFrom::Start(from * 104))?;
        let mut reader = BufReader::new(&current.log);
        let mut out = BufWriter::new(file(path)?);
        let mut frame = [0; 104];
        for _ in from..current.seq {
            reader.read_exact(&mut frame)?;
            out.write_all(&frame[8..40])?;
        }
        out.flush()?;
        out.get_ref().sync_all()?;
        parent.sync_all()
    }

    /// Rebuild into a fresh private directory, keeping this site's own key.
    /// Check both boundaries before creating anything, then recheck while writing.
    pub fn rebuild(
        root: &Path,
        base: &str,
        target: &str,
        path: &Path,
        dest: &Path,
    ) -> io::Result<()> {
        let mut old = Self::open(root)?;
        let (to, approved) = parse_pin(target)?;
        if parse_pin(base)? != (old.seq, old.head) || to <= old.seq {
            return Err(invalid());
        }
        let meta = path.symlink_metadata()?;
        if !meta.is_file()
            || meta.permissions().mode() & 0o077 != 0
            || meta.len() != (to - old.seq) * 32
        {
            return Err(invalid());
        }
        let mut tail = BufReader::new(File::open(path)?);
        let mut digest = [0; 32];
        let mut head = old.head;
        for _ in old.seq..to {
            tail.read_exact(&mut digest)?;
            head = advance(&head, &digest);
        }
        if head != approved {
            return Err(invalid());
        }
        tail.rewind()?;
        let parent = output_parent(root, dest)?;
        fs::DirBuilder::new().mode(0o700).create(dest)?;
        let mut log = BufWriter::new(file(&dest.join("receipts"))?);
        old.log.rewind()?;
        if io::copy(&mut old.log, &mut log)? != old.seq * 104 {
            return Err(invalid());
        }
        head = old.head;
        let mut last = [0; 104];
        for seq in old.seq + 1..=to {
            tail.read_exact(&mut digest)?;
            head = advance(&head, &digest);
            last = seal(&old.key, seq, &digest, &head);
            log.write_all(&last)?;
        }
        if head != approved || tail.read(&mut digest)? != 0 {
            return Err(invalid());
        }
        log.flush()?;
        log.get_ref().sync_all()?;
        drop(log);
        let mut key = file(&dest.join("key"))?;
        key.write_all(&old.key)?;
        key.sync_all()?;
        let mut anchor = file(&dest.join("head"))?;
        anchor.write_all(&last)?;
        anchor.sync_all()?;
        File::open(dest)?.sync_all()?;
        parent.sync_all()?;
        Self::open(dest)?;
        Ok(())
    }
}
