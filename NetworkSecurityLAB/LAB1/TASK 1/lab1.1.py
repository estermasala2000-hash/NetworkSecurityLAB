
import socket
import threading

#Address and port the server binds to (0.0.0.0 = all interfaces)
bind_ip = "0.0.0.0"
bind_port = 9001


store = {}  #key-value data store shared by all client threads
store_lock = threading.Lock()  #lock to synchronize access to the store


def handle_client(client_socket):

    buffer = b""  #buffer holding incoming bytes not yet processed

    while True:
        #receive up to 1024 bytes from the client
        data = client_socket.recv(1024)

        if not data:
            break  #no data means the client closed the connection

        buffer += data  #append the received data to the buffer

        while b"\n" in buffer:  #process every command terminated by a newline
            request, buffer = buffer.split(b"\n", 1)  #split the first complete line from the rest
            request = request.decode("ascii")  #decode the request from bytes to an ASCII string

            parts = request.split(" ", 1)  #split command and arguments (at most once)
            command = parts[0]
            response = "ERR"  #default response for an unrecognized command

            if command == "PING":
                response = "PONG"

            elif command == "ECHO":
                if len(parts) == 2:  #ECHO requires exactly one argument
                    response = parts[1]

            elif command == "SET":
                if len(parts) == 2:  #SET requires a key and a value
                    arguments = parts[1].split(" ", 1)

                    if len(arguments) == 2 and arguments[0] and arguments[1]:
                        key = arguments[0]
                        value = arguments[1]

                        with store_lock:  #acquire the lock before modifying the store
                            store[key] = value

                        response = "OK"

            elif command == "GET":
                if len(parts) == 2:
                    key = parts[1]

                    if key and " " not in key:  #a valid key has no spaces
                        with store_lock:  #acquire the lock before reading the store
                            response = store.get(key, "NOT_FOUND")

            #send the response back to the client
            client_socket.sendall((response + "\n").encode("ascii"))

    client_socket.close()  #close the connection when the client disconnects


#Create the TCP server socket
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

server.bind((bind_ip, bind_port))
server.listen(50) 

while True:
    #block until a new client connects
    client, addr = server.accept()

  
    #handle each client in a separate thread
    client_handler = threading.Thread(
        target=handle_client,
        args=(client,)
    )

    client_handler.start()
