use std::io::{BufReader, BufRead, Write};
use std::net::{TcpListener, TcpStream, SocketAddr};
use std::thread;
use std::sync::{Arc, Mutex};

pub struct Server {
    list: Arc<Mutex<Vec<SocketAddr>>>,
}

impl Server {
    pub fn new() -> Self {
        Server { list: Arc::new(Mutex::new(Vec::new())) }
    }

    pub fn handle_client(mut stream: TcpStream, list: Arc<Mutex<Vec<SocketAddr>>>) {
        let socket: SocketAddr = stream.peer_addr().unwrap();
        println!("New connection from {socket}");
        list.lock().expect("Failed to acquire 'list' lock.").push(socket);

        writeln!(stream, "{socket}").expect("Failed to write socket information to client.");
        let mut reader = BufReader::new(&stream);
        let mut command = String::new();

        while reader.read_line(&mut command).unwrap_or(0) > 0 && command.trim() != "exit" {
            match command.trim() {
                "list" => {
                    for socket in list.lock().unwrap().iter() {
                        println!("{socket}");
                    }
                }
                _ => {
                    println!("From client: {command}");
                }
            }
            command.clear();
        }

    }

    pub fn run(&mut self) {
        println!("The server has started. Accepting new strings from the input buffer.");
        let listener = TcpListener::bind("0.0.0.0:6969").expect("Failed to create server.");

        for stream in listener.incoming() {
            let list_clone = Arc::clone(&self.list);
            thread::spawn (move || {
                Server::handle_client(stream.expect("Could not handle client connection."), list_clone);
            });
        }
    }
}

fn main() {
    let mut server = Server::new();
    server.run();
}