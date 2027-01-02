//! The traffic of a whole device, as packets of IP.

pub mod checksum;
pub mod hijack;
pub mod packet;
mod queue;
pub mod stack;
mod table;
pub mod tcp;
pub mod write;

use std::io;

/// Where packets come from and go to. None of this waits.
pub trait Device {
    /// Goes on to the next packet. Tells whether there is one.
    ///
    /// # Errors
    /// Returns why there will be no more.
    fn receive(&mut self) -> io::Result<bool>;

    /// The packet that [`Self::receive`] went on to. It is read where it lies, as a device may take many from the system at
    /// once.
    fn packet(&self) -> &[u8];

    /// Gives a packet away that is in two pieces, so that what it carries need not be copied behind its head first. The
    /// second one may be empty. Tells whether there was room for it.
    ///
    /// # Errors
    /// Returns why none gets through any more.
    fn send(&mut self, head: &[u8], body: &[u8]) -> io::Result<bool>;
}
