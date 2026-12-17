mod server;
mod client;
use server::Server;

fn main() {
    let mut _server = Server::new();
    _server.run();
}