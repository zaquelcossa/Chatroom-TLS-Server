
use native_tls::{Identity, TlsAcceptor, TlsStream};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

// Shared membership list:
// Username -> Client's TLS connection
type ClientStream = Arc<Mutex<TlsStream<TcpStream>>>;
type Membership = Arc<Mutex<HashMap<String, ClientStream>>>;

// Maximum protocol line size
const MAX_LINE_SIZE: usize = 8192;

// Maximum message length
const MAX_MESSAGE_LENGTH: usize = 1000;

// Send a line to one client
fn send_line(writer: &ClientStream, message: &str) {
    let mut stream = writer.lock().unwrap();

    if let Err(error) = stream.write_all(message.as_bytes()) {
        println!("Error sending message: {}", error);
        return;
    }

    if let Err(error) = stream.flush() {
        println!("Error flushing message: {}", error);
    }
}

// Display current membership
fn print_members(members: &HashMap<String, ClientStream>) {
    println!("\nCurrent chatroom members:");

    if members.is_empty() {
        println!("No users currently in the chatroom.");
    } else {
        for username in members.keys() {
            println!("- {}", username);
        }
    }

    println!();
}

// Broadcast a message to a collection of clients
fn broadcast(recipients: &[ClientStream], message: &str) {
    for writer in recipients {
        send_line(writer, message);
    }
}

// Remove a user and announce their departure
fn leave_room(username: &str, members: &Membership) {
    let mut members = members.lock().unwrap();

    if members.remove(username).is_some() {
        println!("{} has left the chatroom.", username);

        print_members(&members);

        let recipients: Vec<_> = members.values().cloned().collect();

        let message = format!("LEFT {}\r\n", username);

        broadcast(&recipients, &message);
    }
}

// Validate username according to the protocol
fn validate_username(username: &str) -> &'static str {
    if username.is_empty() {
        return "104";
    }

    if username.chars().count() > 16 {
        return "102";
    }

    if !username.chars().all(|c| c.is_ascii_alphanumeric()) {
        return "103";
    }

    "100"
}

// Handle one TLS client connection
fn handle_client(
    tls_stream: TlsStream<TcpStream>,
    members: Membership,
) {
    let address = tls_stream.get_ref().peer_addr().unwrap();

    println!("TLS client connected: {}", address);
    println!("Encrypted connection established!");

    // Allow reads to time out periodically so other threads
    // can write to this same TLS connection.
    if let Err(error) = tls_stream
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(10)))
    {
        println!("Could not set read timeout: {}", error);
        return;
    }

    let stream = Arc::new(Mutex::new(tls_stream));

    let mut username: Option<String> = None;

    // Keep incomplete protocol lines between read attempts
    let mut line: Vec<u8> = Vec::new();

    loop {
        let mut byte = [0u8; 1];

        // Read one byte from the TLS connection
        let read_result = {
            let mut tls = stream.lock().unwrap();
            tls.read(&mut byte)
        };

        match read_result {
            Ok(0) => {
                println!("Client disconnected: {}", address);
                break;
            }

            Ok(_) => {
                line.push(byte[0]);

                // Wait until a complete CRLF line arrives
                if !line.ends_with(b"\r\n") {
                    if line.len() >= MAX_LINE_SIZE {
                        println!("Client {} sent an oversized line.", address);
                        break;
                    }

                    continue;
                }
            }

            Err(ref error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                // Give other threads a chance to acquire the TLS stream
                // for writing messages.
                thread::sleep(Duration::from_millis(1));
                continue;
            }

            Err(ref error) if error.kind() == io::ErrorKind::Interrupted => {
                continue;
            }

            Err(error) => {
                println!("Connection error for {}: {}", address, error);
                break;
            }
        }

        // Remove CRLF from the completed command
        let command_bytes = &line[..line.len() - 2];

        let command = match std::str::from_utf8(command_bytes) {
            Ok(command) => command.to_string(),

            Err(_) => {
                send_line(&stream, "500\r\n");
                line.clear();
                continue;
            }
        };

        line.clear();

        println!("Client {} sent: {}", address, command);

        
        // ==========================================
        // JOIN COMMAND
        // ==========================================

        if command == "JOIN" || command.starts_with("JOIN ") {
            // 500: Client already joined
            if username.is_some() {
                send_line(&stream, "500\r\n");
                continue;
            }

            // Extract username
            let new_username = if command == "JOIN" {
                ""
            } else {
                &command[5..]
            };

            // Validate username
            let status = validate_username(new_username);

            if status != "100" {
                send_line(&stream, &format!("{}\r\n", status));
                continue;
            }

            let new_username = new_username.to_string();

            // Add user and collect recipients while holding the lock
            let recipients = {
                let mut members = members.lock().unwrap();

                // 101: Username already in use
                if members.contains_key(&new_username) {
                    drop(members);
                    send_line(&stream, "101\r\n");
                    continue;
                }

                members.insert(new_username.clone(), stream.clone());

                println!("{} successfully joined!", new_username);
                print_members(&members);

                members.values().cloned().collect::<Vec<_>>()
            };

            username = Some(new_username.clone());

            // 100: Successfully joined
            send_line(&stream, "100\r\n");

            // Announce JOINED to everyone, including new user
            let message = format!("JOINED {}\r\n", new_username);

            broadcast(&recipients, &message);
        }

        // ==========================================
        // EXIT COMMAND
        // ==========================================

        else if command == "EXIT" {
            if let Some(name) = username.take() {
                leave_room(&name, &members);
            }

            // 200: Successfully exited
            send_line(&stream, "200\r\n");

            println!("Client {} exited.", address);

            break;
        }

        // ==========================================
        // PUBLIC MESSAGE
        // ==========================================

        else if command == "PUBLIC" || command.starts_with("PUBLIC ") {
            // 500: Must join before sending messages
            let sender = match &username {
                Some(name) => name.clone(),

                None => {
                    send_line(&stream, "500\r\n");
                    continue;
                }
            };

            // Extract message, preserving spaces
            let message = if command == "PUBLIC" {
                ""
            } else {
                &command[7..]
            };

            // 500: Message contains carriage return or line feed
            if message.contains('\r') || message.contains('\n') {
                send_line(&stream, "500\r\n");
                continue;
            }

            // 301: Message exceeds 1000 characters
            if message.chars().count() > MAX_MESSAGE_LENGTH {
                send_line(&stream, "301\r\n");
                continue;
            }

            // Collect everyone currently in the room
            let recipients: Vec<_> = {
                let members = members.lock().unwrap();
                members.values().cloned().collect()
            };

            // 300: Public message accepted
            send_line(&stream, "300\r\n");

            let formatted_message =
                format!("PUBLIC {} {}\r\n", sender, message);

            println!("Public message from {}: {}", sender, message);

            // Deliver to everyone, including sender
            broadcast(&recipients, &formatted_message);
        }

        // ==========================================
        // PRIVATE MESSAGE
        // ==========================================

        else if command == "PRIVATE" || command.starts_with("PRIVATE ") {
            // 500: Must join before sending messages
            let sender = match &username {
                Some(name) => name.clone(),

                None => {
                    send_line(&stream, "500\r\n");
                    continue;
                }
            };

            // Extract recipient and message
            let remainder = if command == "PRIVATE" {
                ""
            } else {
                &command[8..]
            };

            // Recipient is the first field
            let (recipient, message) = match remainder.find(' ') {
                Some(position) => (
                    &remainder[..position],
                    &remainder[position + 1..],
                ),

                None => (remainder, ""),
            };

            // 403: Invalid or missing recipient
            if validate_username(recipient) != "100" {
                send_line(&stream, "403\r\n");
                continue;
            }

            // 500: Message contains carriage return or line feed
            if message.contains('\r') || message.contains('\n') {
                send_line(&stream, "500\r\n");
                continue;
            }

            // 402: Message exceeds 1000 characters
            if message.chars().count() > MAX_MESSAGE_LENGTH {
                send_line(&stream, "402\r\n");
                continue;
            }

            // Find recipient in membership
            let recipient_writer = {
                let members = members.lock().unwrap();
                members.get(recipient).cloned()
            };

            // 401: Recipient is not in the room
            let recipient_writer = match recipient_writer {
                Some(writer) => writer,

                None => {
                    send_line(&stream, "401\r\n");
                    continue;
                }
            };

            // 400: Private message accepted
            send_line(&stream, "400\r\n");

            let formatted_message =
                format!("PRIVATE {} {}\r\n", sender, message);

            println!(
                "Private message from {} to {}: {}",
                sender, recipient, message
            );

            // Send only to recipient
            send_line(&recipient_writer, &formatted_message);
        }

        // ==========================================
        // OTHER COMMANDS
        // ==========================================

        else {
            send_line(&stream, "500\r\n");
        }
    }

    // Remove user if connection closes unexpectedly
    if let Some(name) = username.take() {
        leave_room(&name, &members);
    }
}

// ==========================================
// MAIN TLS SERVER
// ==========================================

fn main() {
    // Load the PKCS#12 identity containing the certificate and private key
    let identity_data = fs::read("certs/identity.p12")
        .expect("Could not find certs/identity.p12");

    let identity = Identity::from_pkcs12(&identity_data, "chatroom")
        .expect("Could not load TLS identity");

    // Create TLS acceptor
    let acceptor = Arc::new(
        TlsAcceptor::new(identity)
            .expect("Could not create TLS acceptor")
    );

    // Shared membership across all client threads
    let members: Membership = Arc::new(
        Mutex::new(HashMap::new())
    );

    // Listen on port 3500
    let listener = TcpListener::bind("0.0.0.0:3500")
        .expect("Failed to bind to port 3500");

    println!("TLS Chatroom server listening on port 3500...");
    println!("Waiting for encrypted connections...");

    // Accept incoming TCP connections
    for connection in listener.incoming() {
        match connection {
            Ok(tcp_stream) => {
            if let Err(error) = tcp_stream.set_nodelay(true) {
                println!("Could not enable TCP_NODELAY: {}", error);
            }

            let members = Arc::clone(&members);
                let acceptor = Arc::clone(&acceptor);

                // Create separate thread for each client
                thread::spawn(move || {
                    // Perform TLS handshake
                    match acceptor.accept(tcp_stream) {
                        Ok(tls_stream) => {
                            println!("TLS handshake successful!");

                            handle_client(tls_stream, members);
                        }

                        Err(error) => {
                            println!("TLS handshake failed: {}", error);
                        }
                    }
                });
            }

            Err(error) => {
                println!("Error accepting connection: {}", error);
            }
        }
    }
}
