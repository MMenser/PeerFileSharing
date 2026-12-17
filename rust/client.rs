use std::net::{TcpStream, Ipv4Addr, SocketAddrV4};
use std::fs;
use std::io::{BufReader, BufRead, BufWriter, Write, stdin};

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
        reader.read_line(&mut socket_address);
        let addr: SocketAddrV4 = socket_address.trim().parse().expect("Server didn't send IPv4 with port.");

        fs::remove_dir_all("files");
        fs::create_dir("files").expect("Couldn't create file folder.");
        Client {stream: server_stream, username: "mason".to_string(), ip_address: *addr.ip(), port: addr.port() }
    }

    pub fn talk(stream: TcpStream) {
        let mut input = String::new();
        stdin().read_line(&mut input).expect("Failed to read line");
        writeln!(&stream, "{input}");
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

fn main() {
    let client = Client::new();
    let ip = client.get_ip();
    let port = client.get_port();
    println!("IP: {ip}\nPort: {port}");


}