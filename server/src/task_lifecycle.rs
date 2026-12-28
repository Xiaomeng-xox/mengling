//! 回收已结束的请求任务，取消尚未开始的阻塞工作。

use tokio::task::{JoinError, JoinHandle, JoinSet};

/// 只回收已结束的任务，异常退出交给连接驱动处理。
pub(crate) fn reap_ready(handlers: &mut JoinSet<()>) -> Result<(), JoinError> {
    while let Some(result) = handlers.try_join_next() {
        result?;
    }
    Ok(())
}

// 等待方退出时取消排队任务。已经运行的阻塞操作自行结束并归还许可。
struct AbortOnDrop<T>(JoinHandle<T>);
impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if !self.0.is_finished() {
            self.0.abort();
        }
    }
}

pub(crate) async fn run_blocking<F, T>(job: F) -> Result<T, JoinError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let mut task = AbortOnDrop(tokio::task::spawn_blocking(job));
    (&mut task.0).await
}

