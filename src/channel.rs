//! Lock-free hand-offs between the hot thread and the rest of the process.
//!
//! - [`RingBuffer`]: a bounded single-producer single-consumer queue (`rtrb`), for event streams
//!   (hot thread → engine bridge, connection helper → hot thread). Pushing never blocks or
//!   allocates; a full queue is reported, and the hot thread fails closed on it.
//! - [`latest`]: a triple buffer, for state where only the newest value matters (the engine's
//!   control snapshot → hot thread). Reading never waits on the writer.

pub use rtrb::{Consumer, PopError, Producer, PushError, RingBuffer};
pub use triple_buffer::{Input as LatestInput, Output as LatestOutput};

/// A latest-value channel holding `initial` until the first write.
pub fn latest<T: Clone + Send>(initial: T) -> (LatestInput<T>, LatestOutput<T>) {
    triple_buffer::triple_buffer(&initial)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_is_bounded_and_ordered() {
        let (mut tx, mut rx) = RingBuffer::<u32>::new(2);
        tx.push(1).unwrap();
        tx.push(2).unwrap();
        assert!(tx.push(3).is_err());
        assert_eq!(rx.pop(), Ok(1));
        assert_eq!(rx.pop(), Ok(2));
        assert!(rx.pop().is_err());
    }

    #[test]
    fn latest_keeps_only_the_newest() {
        let (mut input, mut output) = latest(0u64);
        assert_eq!(*output.read(), 0);
        input.write(1);
        input.write(2);
        assert_eq!(*output.read(), 2);
    }
}
