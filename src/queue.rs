//! Bounded queues with optional drop-oldest behaviour for latency mode.

use async_channel as mpsc;

/// Try to send `item`, dropping the oldest queued element if the channel is full.
///
/// Returns `Ok(())` on success, or `Err(item)` if the channel is closed.
pub fn send_drop_oldest<T>(
    tx: &mpsc::Sender<T>,
    rx: &mpsc::Receiver<T>,
    mut item: T,
) -> Result<(), T> {
    loop {
        match tx.try_send(item) {
            Ok(()) => return Ok(()),
            Err(mpsc::TrySendError::Closed(v)) => return Err(v),
            Err(mpsc::TrySendError::Full(v)) => {
                item = v;
                // Drop one oldest element to make room. If the receiver is
                // racing us, try_send may still fail and we loop.
                let _ = rx.try_recv();
                if tx.is_closed() {
                    return Err(item);
                }
            }
        }
    }
}

/// Async send that drops oldest on overflow instead of awaiting capacity.
pub async fn send_drop_oldest_async<T>(
    tx: &mpsc::Sender<T>,
    rx: &mpsc::Receiver<T>,
    item: T,
) -> Result<(), T> {
    send_drop_oldest(tx, rx, item)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drop_oldest_keeps_newest() {
        let (tx, rx) = mpsc::bounded(2);
        send_drop_oldest(&tx, &rx, 1).unwrap();
        send_drop_oldest(&tx, &rx, 2).unwrap();
        send_drop_oldest(&tx, &rx, 3).unwrap();
        let a = rx.try_recv().unwrap();
        let b = rx.try_recv().unwrap();
        // 1 was dropped; 2 and 3 remain (order preserved among survivors).
        assert_eq!((a, b), (2, 3));
    }

    #[test]
    fn closed_channel_returns_item() {
        let (tx, rx) = mpsc::bounded(1);
        drop(rx);
        assert_eq!(send_drop_oldest(&tx, &mpsc::bounded::<i32>(1).1, 9), Err(9));
    }
}
