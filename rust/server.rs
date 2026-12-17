use std::io::Write;
use std::net::{TcpListener, TcpStream, SocketAddr};
use crate::client::Client;


pub struct Server {
    list: Vec<Client>,
}

impl Server {
    pub fn new() -> Self {
        Server { list: Vec::new() }
    }

    pub fn print_list(&self) {
        for client in &self.list { // without the & here, the for loop would try to take ownership of the vector
            println!("{} - {}", client.get_username(), client.get_ip());
        }
    }

    pub fn handle_client(&self, mut stream: TcpStream) {
        let socket: SocketAddr = stream.peer_addr().unwrap();
        println!("New connection from {socket}");
        stream.write_all(format!("{socket}").as_bytes()).expect("Failed to write socket info to stream.");
    }

    pub fn run(&mut self) {
        println!("The server has started. Accepting new strings from the input buffer.");
        let mut command = String::new();

        let listener = TcpListener::bind("0.0.0.0:6969").expect("Failed to create server.");

        for stream in listener.incoming() {
            self.handle_client(stream.expect("Could not handle client connection."));
        }


        // while command.trim() != "exit" {
        //     command.clear();
        //     io::stdin().read_line(&mut command).expect("Failed to read line");
        //     let parts: Vec<&str> = command.split_whitespace().collect();

        //     if parts.len() > 0 && parts[0] == "/username" {
        //         self.list.push(Client::new(parts[1].to_string(), 1));
        //         self.print_list();
        //     }

        //     println!("Recieved: {command}")
        // }
    }
}