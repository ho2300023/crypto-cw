import socket
import struct
from des import decryptECB

SECRET_KEY = b'LegacyBk'
HOST = '127.0.0.1'
PORT = 5000

def recvAll(conn, n):
    data = b''
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            return None
        data += chunk
    return data

def startServer():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(1)
    print('Mainframe server listening on ' + HOST + ':' + str(PORT))

    conn, addr = server.accept()
    print('Client connected from', addr)

    header = recvAll(conn, 4)
    if not header:
        print('No data received')
        return

    length = struct.unpack('!I', header)[0]
    ciphertext = recvAll(conn, length)
    if not ciphertext:
        print('Connection closed before full message arrived')
        return

    print('Received ciphertext (hex):', ciphertext.hex())

    try:
        transaction = decryptECB(ciphertext, SECRET_KEY).decode('utf-8')
    except ValueError as err:
        print('Decryption failed:', err)
        return

    print('Decrypted transaction:', transaction)

    conn.close()
    server.close()

if __name__ == '__main__':
    startServer()