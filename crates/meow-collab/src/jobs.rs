use crate::wire::{Blob, Reply, State, INPUT, OUTPUT};
use anyhow::{ensure, Result};
use image::{codecs::jpeg::JpegEncoder, ImageFormat, ImageReader};
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    io::{Cursor, Read, Write},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    sync::{watch, Semaphore},
    time::{timeout, Instant},
};

const RETAIN: Duration = Duration::from_secs(600);
const DEADLINE: Duration = Duration::from_secs(20);

pub fn new_id() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

// This entry point runs in a child of the receiving CLI. No executable,
// arguments or file paths are accepted from the sending device.
pub fn worker() -> Result<()> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(INPUT as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= INPUT, "input too large");
    let format = image::guess_format(&bytes)?;
    ensure!(
        matches!(format, ImageFormat::Png | ImageFormat::Jpeg),
        "unsupported format"
    );
    let reader = || ImageReader::with_format(Cursor::new(&bytes), format);
    let (w, h) = reader().into_dimensions()?;
    ensure!(
        w > 0 && h > 0 && w <= 16384 && h <= 16384 && u64::from(w) * u64::from(h) <= 16_000_000,
        "image dimensions"
    );
    let mut img = reader().decode()?;
    if w > 320 || h > 320 {
        img = img.thumbnail(320, 320);
    }
    let mut rgb = image::RgbImage::from_pixel(img.width(), img.height(), image::Rgb([255; 3]));
    for (dst, src) in rgb.pixels_mut().zip(img.to_rgba8().pixels()) {
        let a = u16::from(src[3]);
        for c in 0..3 {
            dst[c] = ((u16::from(src[c]) * a + 255 * (255 - a) + 127) / 255) as u8;
        }
    }
    let mut jpeg = Vec::new();
    JpegEncoder::new_with_quality(&mut jpeg, 85).encode_image(&rgb)?;
    ensure!(jpeg.len() <= OUTPUT, "result too large");
    std::io::stdout().write_all(&jpeg)?;
    Ok(())
}

async fn execute(input: Vec<u8>, mut stop: watch::Receiver<bool>) -> Result<Vec<u8>> {
    let mut child = Command::new(std::env::current_exe()?)
        .arg("worker")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut writer = child.stdin.take().unwrap();
    let reader = child.stdout.take().unwrap();
    let run = async {
        writer.write_all(&input).await?;
        drop(writer);
        let mut bytes = Vec::new();
        reader
            .take(OUTPUT as u64 + 1)
            .read_to_end(&mut bytes)
            .await?;
        ensure!(
            !bytes.is_empty() && bytes.len() <= OUTPUT && child.wait().await?.success(),
            "worker failed"
        );
        Ok(bytes)
    };
    let result = tokio::select! {
        _=stop.changed()=>Err(anyhow::anyhow!("cancelled")),
        res=timeout(DEADLINE,run)=>res.unwrap_or_else(|_|Err(anyhow::anyhow!("deadline"))),
    };
    if result.is_err() {
        let _ = child.kill().await;
    }
    result
}

struct Task {
    state: watch::Sender<State>,
    stop: watch::Sender<bool>,
    finished: Option<Instant>,
    jpeg: Option<Vec<u8>>,
}

pub struct Jobs {
    tasks: Mutex<HashMap<String, Task>>,
    cpu: Semaphore,
}
impl Jobs {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            tasks: Mutex::default(),
            cpu: Semaphore::new(1),
        })
    }

    pub fn submit(self: &Arc<Self>, input: Vec<u8>) -> Result<Reply> {
        let mut tasks = self.tasks.lock();
        ensure!(
            tasks.len() < 64 && tasks.values().filter(|t| t.finished.is_none()).count() < 4,
            "task limit"
        );
        let id = new_id();
        let (stop, mut signal) = watch::channel(false);
        tasks.insert(
            id.clone(),
            Task {
                state: watch::channel(State::Queued).0,
                stop,
                finished: None,
                jpeg: None,
            },
        );
        let jobs = Arc::clone(self);
        let key = id.clone();
        tokio::spawn(async move {
            let permit = tokio::select! {
                permit=jobs.cpu.acquire()=>permit.ok(),
                _=signal.changed()=>None,
            };
            let start = {
                let tasks = jobs.tasks.lock();
                let t = &tasks[&key];
                if permit.is_some() && !*t.stop.borrow() {
                    t.state.send_replace(State::Running);
                    true
                } else {
                    false
                }
            };
            let output = if start {
                execute(input, signal).await.ok()
            } else {
                None
            };
            let mut tasks = jobs.tasks.lock();
            let t = tasks.get_mut(&key).unwrap();
            let state = if *t.stop.borrow() {
                State::Cancelled
            } else if output.is_some() {
                t.jpeg = output;
                State::Completed
            } else {
                State::Failed
            };
            t.finished = Some(Instant::now());
            t.state.send_replace(state);
        });
        Ok(Reply::Task {
            id,
            state: State::Queued,
        })
    }
    pub fn expire(&self) {
        self.tasks
            .lock()
            .retain(|_, t| t.finished.is_none_or(|at| at.elapsed() < RETAIN));
    }
    pub fn status(&self, id: String) -> Result<Reply> {
        let tasks = self.tasks.lock();
        let t = tasks
            .get(&id)
            .ok_or_else(|| anyhow::anyhow!("unknown task"))?;
        let state = *t.state.borrow();
        Ok(Reply::Task { id, state })
    }
    pub async fn cancel(&self, id: String) -> Result<Reply> {
        let mut status = {
            let tasks = self.tasks.lock();
            let t = tasks
                .get(&id)
                .ok_or_else(|| anyhow::anyhow!("unknown task"))?;
            if t.finished.is_none() {
                t.state.send_replace(State::Cancelling);
                t.stop.send_replace(true);
            }
            t.state.subscribe()
        };
        let state = *status.wait_for(|s| *s != State::Cancelling).await?;
        Ok(Reply::Task { id, state })
    }
    pub fn fetch(&self, id: String) -> Result<(Reply, Vec<u8>)> {
        let tasks = self.tasks.lock();
        let bytes = tasks
            .get(&id)
            .and_then(|t| t.jpeg.as_ref())
            .ok_or_else(|| anyhow::anyhow!("result unavailable"))?;
        Ok((
            Reply::Result {
                id,
                jpeg: Blob::new(bytes),
            },
            bytes.clone(),
        ))
    }
}

impl Jobs {
    pub(crate) fn snapshot(&self) -> Vec<Reply> {
        self.expire();
        self.tasks
            .lock()
            .iter()
            .map(|(id, t)| Reply::Task {
                id: id.clone(),
                state: *t.state.borrow(),
            })
            .collect()
    }
    pub(crate) fn stop_all(&self) {
        for t in self.tasks.lock().values().filter(|t| t.finished.is_none()) {
            t.stop.send_replace(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn queued_tasks_can_be_cancelled_at_capacity() {
        let jobs = Jobs::new();
        let _occupied = jobs.cpu.acquire().await.unwrap();
        let mut keys = Vec::new();
        for _ in 0..4 {
            let Reply::Task {
                id,
                state: State::Queued,
            } = jobs.submit(vec![0]).unwrap()
            else {
                panic!()
            };
            keys.push(id);
        }
        assert!(jobs.submit(vec![0]).is_err());
        for key in keys {
            let result = timeout(Duration::from_secs(1), jobs.cancel(key.clone()))
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                result,
                Reply::Task {
                    state: State::Cancelled,
                    ..
                }
            ));
            assert!(jobs.fetch(key).is_err());
        }
        let Reply::Task { id, .. } = jobs.submit(vec![0]).unwrap() else {
            panic!()
        };
        jobs.cancel(id).await.unwrap();
    }

    #[tokio::test]
    async fn finished_results_expire() {
        let jobs = Jobs::new();
        let id = new_id();
        jobs.tasks.lock().insert(
            id.clone(),
            Task {
                state: watch::channel(State::Completed).0,
                stop: watch::channel(false).0,
                finished: Some(Instant::now()),
                jpeg: Some(vec![1, 2, 3]),
            },
        );
        jobs.expire();
        assert!(jobs.fetch(id.clone()).is_ok());
        jobs.tasks.lock().get_mut(&id).unwrap().finished = Some(Instant::now() - RETAIN);
        jobs.expire();
        assert!(jobs.status(id.clone()).is_err());
        assert!(jobs.fetch(id).is_err());
    }
}
