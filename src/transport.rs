//! A connection is either plain TCP or TLS over TCP; both are used through this trait.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};

use rustls::{ClientConnection, ServerConnection, StreamOwned};

pub trait Transport: Read + Write + Send {
    /// Ends the connection cleanly (TLS close_notify, then TCP shutdown).
    fn close(&mut self);
}

pub type Conn = Box<dyn Transport>;

impl Transport for TcpStream {
    fn close(&mut self) {
        let _ = self.flush();
        let _ = self.shutdown(Shutdown::Write);
    }
}

impl Transport for StreamOwned<ClientConnection, TcpStream> {
    fn close(&mut self) {
        self.conn.send_close_notify();
        let _ = self.flush();
        let _ = self.sock.shutdown(Shutdown::Write);
    }
}

impl Transport for StreamOwned<ServerConnection, TcpStream> {
    fn close(&mut self) {
        self.conn.send_close_notify();
        let _ = self.flush();
        let _ = self.sock.shutdown(Shutdown::Write);
    }
}
