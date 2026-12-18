use std::net::{TcpStream, Ipv4Addr, SocketAddrV4};
use std::fs;
use std::io::{BufReader, BufRead, Write, stdin};
use std::thread;
use std::fmt;

pub struct Client {
    stream: TcpStream,
    username: String,
    ip_address: Ipv4Addr,
    port: u16,
}

impl Client {
    pub fn new() -> Self {
        let server_stream = TcpStream::connect("127.0.0.1:6969").expect("Couldn't connect to the server.");
        let mut reader = BufReader::new(&server_stream);
        let mut socket_address = String::new();
        let _  = reader.read_line(&mut socket_address);
        let addr: SocketAddrV4 = socket_address.trim().parse().expect("Server didn't send IPv4 with port.");

        fs::remove_dir_all("files").expect("Failed to remove files from /files.");
        fs::create_dir("files").expect("Couldn't create file folder.");
        Client {stream: server_stream, username: "mason".to_string(), ip_address: *addr.ip(), port: addr.port() }
    }

    pub fn talk(&self) {
        let stream_cpy = self.stream.try_clone().expect("Could not clone client's TCP stream.");
        Client::read_from_stream(stream_cpy);

        // Writer thread
        let mut input = String::new();
        while stdin().read_line(&mut input).expect("Failed to read line") > 0 {
            let _ = writeln!(&self.stream, "{input}"); 
        }      
    }

    pub fn read_from_stream(cloned_stream: TcpStream) {
        // Reader thread
        thread::spawn( move || {
            println!("Hello from the reader process");
            let mut reader = BufReader::new(&cloned_stream);
            let mut command = String::new();

            while reader.read_line(&mut command).unwrap_or(0) > 0 {
                println!("From server: {command}");
            }
            println!("Socket has closed from the server. Terminating the client's reader thread.");
        });
    }   

    pub fn get_username(&self) -> &str {
        &self.username  // without the & here, whoever calls the function would take ownership of the string
    }

    pub fn get_ip(&self) -> Ipv4Addr {
        self.ip_address
    }

    pub fn get_port(&self) -> u16 {
        self.port
    }
}

impl fmt::Display for Client {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} @ {}:{}", self.username, self.ip_address, self.port)
    }
}

fn main() {
    let client = Client::new();
    let ip = client.get_ip();
    let port = client.get_port();
    println!("IP: {ip}\nPort: {port}");
    client.talk();
}