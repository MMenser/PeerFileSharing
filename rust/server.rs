use std::io::{BufReader, BufRead, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::sync::{Arc, Mutex};
use std::collections::HashMap;

struct ClientEntry {
    socket: SocketAddr,
    stream: TcpStream,
}

struct Shared {
    list: Mutex<HashMap<u16, ClientEntry>>,
    requests: Mutex<HashMap<u16, (u16, u16)>>, // requestor id, requested id and port
    counter: Mutex<u16>,
}

pub struct Server {
    shared_data: Arc<Shared>,
}

impl Server {
    pub fn new() -> Self {
        let list = Mutex::new(HashMap::new());
        let requests = Mutex::new(HashMap::new());
        let counter = Mutex::new(0);
        let shared_data = Arc::new(Shared {list, requests, counter });
        Server { shared_data}
    }

    fn handle_client(mut stream: TcpStream, server_data: Arc<Shared>) {
        let socket: SocketAddr = stream.peer_addr().unwrap();
        println!("New connection from {socket}");
        let id = {
            let mut counter = server_data.counter.lock().expect("Failed to acquire counter lock.");
            *counter += 1;
            *counter
        };
        let stream_for_struct = stream.try_clone().expect("Failed to copy stream for client struct.");
        let client = ClientEntry { socket, stream: stream_for_struct };
        println!("Adding new client to list.");
        server_data.list.lock().expect("Failed to acquire 'list' lock.").insert(id, client);

        writeln!(stream, "{socket}").expect("Failed to write socket information to client.");
        let mut reader = BufReader::new(&stream);
        let mut command = String::new();
        

        while reader.read_line(&mut command).unwrap_or(0) > 0 && command.trim() != "exit" {
            let words: Vec<&str> = command.split_whitespace().collect();

            match words.as_slice() {
                ["list"] => {
                    for (key, value) in server_data.list.lock().unwrap().iter() {
                        let socket = value.socket;
                        writeln!(&stream, "{key}. {socket}").expect("Couldn't write list to client.");
                    }
                }
                ["connect", name, port] => {
                    println!("Connection request to {name}");
                    let port = port.parse::<u16>().unwrap();
                    match name.parse::<u16>() {
                        Ok(peer_id) => {
                            let map = server_data.list.lock().unwrap();
                            if let Some(peer) = map.get(&peer_id) {
                                writeln!(&peer.stream, "Connection request from {id} on {port}").expect("Unable to send request to target peer.");
                                server_data.requests.lock().unwrap().insert(id, (peer_id, port)); // add requester, requested
                            }
                            else {
                                print!("Peer not found.");
                            }
                        }
                        Err(_) => {
                            print!("{name} is not a valid id.");
                        }
                    }

                    
                }
                ["accept", name] => {
                    match name.parse::<u16>() {
                        Ok(peer_id) => { // accept request from peer_id
                            let client_list = server_data.list.lock().unwrap();
                            let requests = server_data.requests.lock().unwrap();
                            if let Some(&(target, port)) = requests.get(&peer_id) && target == id { // requestor exists AND has sent a request to this stream
                                let peer_ip = &client_list.get(&target).unwrap().socket.ip();
                                writeln!(&client_list.get(&peer_id).unwrap().stream, "Connection accepted by {id}").expect("Unable to send confirmation to requestor.");
                                writeln!(&stream, "peer {peer_ip} {port}").expect("Unable to send port information to target peer.");
                                break;
                            }
                            else {
                                println!("Peer not found.");
                            }
                        }
                        Err(_) => {
                            print!("{name} is not a valid id.");
                        }
                    }
                }
                _ => {
                    print!("From client: {command}");
                }
            }
            command.clear();
        }

        // client has disconnect
        *server_data.counter.lock().unwrap() -= 1;
        server_data.list.lock().unwrap().remove(&id);
        server_data.requests.lock().unwrap().retain(|key, (requested, _)| *key != id && *requested != id);
    }

    // fn create_peer_connection(requester: &ClientEntry, requested: &ClientEntry) {
    //     println!("Entered peer connection.");
    //     let requester_addr = requester.socket;

    //     let mut reader = BufReader::new(&requested.stream);
    //     let mut peer_response = String::new();

    //     let _ = writeln!(&requested.stream, "Incoming request from {requester_addr}");
    //     while reader.read_line(&mut peer_response).unwrap_or(0) > 0 {
    //         match peer_response {
                
    //         }
    //     }
    // }

    pub fn run(&mut self) {
        println!("The server has started. Accepting new strings from the input buffer.");
        let listener = TcpListener::bind("0.0.0.0:6969").expect("Failed to create server.");

        for stream in listener.incoming() {
            let shared_data_clone = Arc::clone(&self.shared_data);

            thread::spawn (move || {
                Server::handle_client(stream.expect("Could not handle client connection."), shared_data_clone);
            });
        }
    }
}

fn main() {
    let mut server = Server::new();
    server.run();
}