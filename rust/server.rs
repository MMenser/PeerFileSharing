use std::io::{BufReader, BufRead, Write};
use std::net::{TcpListener, TcpStream, SocketAddr};
use std::thread;
use std::sync::{Arc, Mutex};
use std::collections::HashMap;

pub struct Server {
    list: Arc<Mutex<HashMap<u16, SocketAddr>>>,
    client_counter: Arc<Mutex<u16>>,
}

impl Server {
    pub fn new() -> Self {
        Server { list: Arc::new(Mutex::new(HashMap::new())), client_counter: Arc::new(Mutex::new(0)) }
    }

    pub fn handle_client(mut stream: TcpStream, list: Arc<Mutex<HashMap<u16, SocketAddr>>>, client_counter: Arc<Mutex<u16>>) {
        let socket: SocketAddr = stream.peer_addr().unwrap();
        println!("New connection from {socket}");
        let id = {
            let mut counter = client_counter.lock().expect("Failed to acquire counter lock.");
            *counter += 1;
            *counter
        };
        list.lock().expect("Failed to acquire 'list' lock.").insert(id, socket);

        writeln!(stream, "{socket}").expect("Failed to write socket information to client.");
        let mut reader = BufReader::new(&stream);
        let mut command = String::new();

        while reader.read_line(&mut command).unwrap_or(0) > 0 && command.trim() != "exit" {
            let words: Vec<&str> = command.split_whitespace().collect();

            match words.as_slice() {
                ["list"] => {
                    for (key, value) in list.lock().unwrap().iter() {
                        println!("{key}. {value}");
                    }
                }
                ["connect", name] => {
                    println!("Sending request to {name}");
                }
                _ => {
                    println!("From client: {command}");
                }
            }
            command.clear();
        }

    }

    // pub fn create_peer_connection() {

    // }

    pub fn run(&mut self) {
        println!("The server has started. Accepting new strings from the input buffer.");
        let listener = TcpListener::bind("0.0.0.0:6969").expect("Failed to create server.");

        for stream in listener.incoming() {
            let list_clone = Arc::clone(&self.list);
            let client_counter_clone = Arc::clone(&self.client_counter);

            thread::spawn (move || {
                Server::handle_client(stream.expect("Could not handle client connection."), list_clone, client_counter_clone);
            });
        }
    }
}

fn main() {
    let mut server = Server::new();
    server.run();
}