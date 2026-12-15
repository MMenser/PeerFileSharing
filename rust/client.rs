use std::net::TcpStream;

pub struct Client {
    username: String,
    ip_address: i32,
}

impl Client {
    pub fn new(username: String, ip: i32) -> Self {
        Client {username, ip_address: ip}
    }

    pub fn get_username(&self) -> &str {
        &self.username  // without the & here, whoever calls the function would take ownership of the string
    }

    pub fn get_ip(&self) -> i32 {
        self.ip_address
    }
}

fn main() {
    let mut server_stream = TcpStream::connect("127.0.0.1:6969").expect("Couldn't connect to the server.");
    while true {
        
    }
}