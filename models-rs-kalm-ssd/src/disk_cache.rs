//! Exact, bounded, single-owner SSD cache. Corruption is a miss, never evidence.
use anyhow::{bail, Result};
use candle_core::{DType, Device, Tensor};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};
const MAGIC: &[u8; 8] = b"KALMEC01";
const MAX_ENTRY: usize = 8 * 1024 * 1024;
pub struct DiskCache {
    root: PathBuf,
    recipe: [u8; 32],
    hidden: usize,
    cap: u64,
    _owner: File,
    state: Mutex<[u64; 3]>,
}
impl DiskCache {
    pub fn open(root: &Path, recipe: [u8; 32], hidden: usize, cap: u64) -> Result<Self> {
        if cap < 1024 || cap > 2 * 1024 * 1024 * 1024 || hidden == 0 || hidden > 8192 {
            bail!("invalid SSD cache bounds");
        }
        fs::create_dir_all(root)?;
        if fs::symlink_metadata(root)?.file_type().is_symlink() {
            bail!("SSD cache root cannot be symlink");
        }
        let owner = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("owner.lock"))?;
        owner
            .try_lock()
            .map_err(|_| anyhow::anyhow!("SSD cache already owned"))?;
        let out = Self {
            root: root.to_path_buf(),
            recipe,
            hidden,
            cap,
            _owner: owner,
            state: Mutex::new([0; 3]),
        };
        out.evict(0)?;
        Ok(out)
    }
    fn key(&self, ids: &[u32]) -> PathBuf {
        let mut h = blake3::Hasher::new();
        h.update(&self.recipe);
        h.update(&(self.hidden as u64).to_le_bytes());
        for id in ids {
            h.update(&id.to_le_bytes());
        }
        self.root.join(format!("enc-{}.bin", h.finalize().to_hex()))
    }
    fn size(&self, ids: &[u32]) -> Option<usize> {
        if ids.is_empty() || ids.len() > 4096 {
            return None;
        }
        let size = 48usize
            .checked_add(ids.len().checked_mul(4)?)?
            .checked_add(ids.len().checked_mul(self.hidden)?.checked_mul(4)?)?
            .checked_add(32)?;
        (size <= MAX_ENTRY).then_some(size)
    }
    fn read(&self, ids: &[u32]) -> Option<Tensor> {
        let expected = self.size(ids)?;
        let path = self.key(ids);
        let metadata = fs::symlink_metadata(&path).ok()?;
        if !metadata.is_file() || metadata.len() != expected as u64 {
            return None;
        }
        let mut b = Vec::with_capacity(expected);
        File::open(&path)
            .ok()?
            .take((expected + 1) as u64)
            .read_to_end(&mut b)
            .ok()?;
        if b.len() != expected || &b[..8] != MAGIC || b[8..40] != self.recipe {
            return None;
        }
        if u32::from_le_bytes(b[40..44].try_into().ok()?) as usize != ids.len()
            || u32::from_le_bytes(b[44..48].try_into().ok()?) as usize != self.hidden
        {
            return None;
        }
        if blake3::hash(&b[..expected - 32]).as_bytes() != &b[expected - 32..] {
            return None;
        }
        for (i, id) in ids.iter().enumerate() {
            if b[48 + i * 4..52 + i * 4] != id.to_le_bytes() {
                return None;
            }
        }
        let start = 48 + ids.len() * 4;
        let values: Vec<f32> = b[start..expected - 32]
            .chunks_exact(4)
            .map(|c| f32::from_bits(u32::from_le_bytes(c.try_into().unwrap())))
            .collect();
        if values.iter().any(|v| !v.is_finite()) {
            return None;
        }
        let tensor = Tensor::from_vec(values, (ids.len(), self.hidden), &Device::Cpu).ok()?;
        // Eviction uses mtime: only validated hits refresh recency. Coalesce metadata
        // writes, and do not turn a harmless timestamp failure into model recompute.
        let now = std::time::SystemTime::now();
        if metadata
            .modified()
            .ok()
            .and_then(|last| now.duration_since(last).ok())
            .is_some_and(|age| age >= std::time::Duration::from_secs(60))
        {
            if let Ok(file) = OpenOptions::new().write(true).open(&path) {
                let _ = file.set_modified(now);
            }
        }
        Some(tensor)
    }
    /// Cheap presence check for the warmer: right-sized regular file, no read, no recency refresh, no stats.
    pub fn contains(&self, ids: &[u32]) -> bool {
        let Some(expected) = self.size(ids) else {
            return false;
        };
        fs::symlink_metadata(self.key(ids))
            .map(|m| m.is_file() && m.len() == expected as u64)
            .unwrap_or(false)
    }
    pub fn get(&self, ids: &[u32]) -> Option<Tensor> {
        let mut stats = self.state.lock().ok()?;
        let value = self.read(ids);
        stats[if value.is_some() { 0 } else { 1 }] += 1;
        value
    }
    fn evict(&self, incoming: u64) -> Result<()> {
        let mut entries = Vec::new();
        let mut total = 0u64;
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with("enc-") || !name.ends_with(".bin") {
                continue;
            }
            let meta = fs::symlink_metadata(entry.path())?;
            if !meta.is_file() {
                continue;
            }
            total = total.saturating_add(meta.len());
            entries.push((meta.modified().ok(), entry.path(), meta.len()));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        for (_, path, size) in entries {
            if total.saturating_add(incoming) <= self.cap {
                break;
            }
            fs::remove_file(path)?;
            total = total.saturating_sub(size);
        }
        Ok(())
    }
    pub fn put(&self, ids: &[u32], tensor: &Tensor) -> Result<()> {
        let mut stats = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("cache lock poisoned"))?;
        let size = self
            .size(ids)
            .ok_or_else(|| anyhow::anyhow!("invalid cached shape"))?;
        if size as u64 > self.cap
            || tensor.dtype() != DType::F32
            || tensor.dims() != [ids.len(), self.hidden]
        {
            bail!("invalid cached tensor");
        }
        let values = tensor.flatten_all()?.to_vec1::<f32>()?;
        if values.iter().any(|v| !v.is_finite()) {
            bail!("nonfinite cached tensor");
        }
        let mut bytes = Vec::with_capacity(size);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.recipe);
        bytes.extend_from_slice(&(ids.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(self.hidden as u32).to_le_bytes());
        for id in ids {
            bytes.extend_from_slice(&id.to_le_bytes());
        }
        for v in values {
            bytes.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        let checksum = blake3::hash(&bytes);
        bytes.extend_from_slice(checksum.as_bytes());
        let path = self.key(ids);
        if path.exists() {
            fs::remove_file(&path)?;
        }
        self.evict(size as u64)?;
        let tmp = self.root.join("entry.pending");
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(&self.root)?.sync_all()?;
        stats[2] += 1;
        Ok(())
    }
    pub fn stats(&self) -> [u64; 3] {
        self.state.lock().map(|v| *v).unwrap_or([0; 3])
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn root() -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "kalm-ssd-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&p).unwrap();
        p
    }
    #[test]
    fn restart_preserves_bits_and_refuses_wrong_identity_or_corruption() {
        let p = root();
        let ids = [3, 7];
        let values = vec![0.1f32, -0.0, 1.75, -23.5];
        let t = Tensor::from_vec(values.clone(), (2, 2), &Device::Cpu).unwrap();
        let c = DiskCache::open(&p, [1; 32], 2, 4096).unwrap();
        assert!(DiskCache::open(&p, [1; 32], 2, 4096).is_err());
        c.put(&ids, &t).unwrap();
        drop(c);
        let c = DiskCache::open(&p, [1; 32], 2, 4096).unwrap();
        let got = c
            .get(&ids)
            .unwrap()
            .flatten_all()
            .unwrap()
            .to_vec1::<f32>()
            .unwrap();
        assert_eq!(
            got.iter().map(|v| v.to_bits()).collect::<Vec<_>>(),
            values.iter().map(|v| v.to_bits()).collect::<Vec<_>>()
        );
        assert!(c.get(&[3, 8]).is_none());
        let path = c.key(&ids);
        let mut bytes = fs::read(&path).unwrap();
        bytes[60] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(c.get(&ids).is_none());
        c.put(&ids, &t).unwrap();
        drop(c);
        let c = DiskCache::open(&p, [2; 32], 2, 4096).unwrap();
        assert!(c.get(&ids).is_none());
        drop(c);
        fs::remove_dir_all(p).unwrap();
    }
    #[test]
    fn bounds_and_shapes_are_enforced() {
        let p = root();
        let c = DiskCache::open(&p, [1; 32], 2, 1024).unwrap();
        for id in 0..20 {
            let ids = vec![id; 16];
            let t = Tensor::zeros((16, 2), DType::F32, &Device::Cpu).unwrap();
            c.put(&ids, &t).unwrap();
        }
        let total: u64 = fs::read_dir(&p)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "bin"))
            .map(|e| e.metadata().unwrap().len())
            .sum();
        assert!(total <= 1024);
        assert!(c
            .put(
                &[1],
                &Tensor::zeros((2, 2), DType::F32, &Device::Cpu).unwrap()
            )
            .is_err());
        assert!(c.get(&vec![1; 4097]).is_none());
        drop(c);
        fs::remove_dir_all(p).unwrap();
    }
    #[test]
    fn validated_hot_entry_survives_pressure_with_coalesced_recency() {
        let p = root();
        let c = DiskCache::open(&p, [1; 32], 2, 1024).unwrap();
        let a = vec![1; 32];
        let b = vec![2; 32];
        let d = vec![3; 32];
        let values: Vec<f32> = (0..64).map(|i| i as f32 * 0.125 - 3.0).collect();
        let t = Tensor::from_vec(values.clone(), (32, 2), &Device::Cpu).unwrap();
        c.put(&a, &t).unwrap();
        c.put(&b, &t).unwrap();
        for (ids, sec) in [(&a, 1), (&b, 2)] {
            File::options()
                .write(true)
                .open(c.key(ids))
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(sec))
                .unwrap();
        }
        let hit = c
            .get(&a)
            .unwrap()
            .flatten_all()
            .unwrap()
            .to_vec1::<f32>()
            .unwrap();
        assert_eq!(
            hit.iter().map(|v| v.to_bits()).collect::<Vec<_>>(),
            values.iter().map(|v| v.to_bits()).collect::<Vec<_>>()
        );
        let refreshed = fs::metadata(c.key(&a)).unwrap().modified().unwrap();
        assert!(refreshed > std::time::UNIX_EPOCH + std::time::Duration::from_secs(2));
        assert!(c.get(&a).is_some());
        assert_eq!(
            fs::metadata(c.key(&a)).unwrap().modified().unwrap(),
            refreshed
        );
        c.put(&d, &t).unwrap();
        assert!(c.get(&a).is_some());
        assert!(c.get(&b).is_none());
        assert!(c.get(&d).is_some());
        drop(c);
        fs::remove_dir_all(p).unwrap();
    }
    #[test]
    fn corrupt_hit_never_refreshes_recency() {
        let p = root();
        let c = DiskCache::open(&p, [1; 32], 2, 1024).unwrap();
        let ids = [1, 2];
        c.put(
            &ids,
            &Tensor::zeros((2, 2), DType::F32, &Device::Cpu).unwrap(),
        )
        .unwrap();
        let path = c.key(&ids);
        let mut bytes = fs::read(&path).unwrap();
        bytes[60] ^= 1;
        fs::write(&path, bytes).unwrap();
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1);
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(old)
            .unwrap();
        assert!(c.get(&ids).is_none());
        assert_eq!(fs::metadata(path).unwrap().modified().unwrap(), old);
        drop(c);
        fs::remove_dir_all(p).unwrap();
    }
}
