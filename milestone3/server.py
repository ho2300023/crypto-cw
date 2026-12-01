import json
import socket
import struct
from rsa import loadKey, sign, verify
from dh import genDhKeys, sharedSecret
from hashlib import sha256
from aes import gcmDecrypt
from pki import pkiFile, loadJson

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

def sendMsg(conn, msg):
    data = json.dumps(msg).encode('utf-8')
    conn.sendall(struct.pack('!I', len(data)) + data)

def recvMsg(conn):
    header = recvAll(conn, 4)
    if not header:
        return None
    length = struct.unpack('!I', header)[0]
    return json.loads(recvAll(conn, length).decode('utf-8'))

def startServer():
    serverKey = loadKey(pkiFile('server_key.json'))
    serverCert = loadJson('server_cert.json')
    truststore = loadJson('truststore.json')

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(1)
    print('Mainframe server listening on ' + HOST + ':' + str(PORT))

    conn, addr = server.accept()
    print('Client connected from', addr)

    dhPrivate, dhPublic = genDhKeys()
    signature = sign(serverKey, str(dhPublic).encode())
    sendMsg(conn, {'cert': serverCert, 'dh': dhPublic, 'signature': signature.hex()})
    print('Sent DH public key signed with server RSA key')

    reply = recvMsg(conn)
    if not reply or 'error' in reply:
        print('Client rejected the handshake')
        return

    secret = sharedSecret(dhPrivate, reply['dh'])
    key = sha256(str(secret).encode()).digest()
    print('Session key created (fingerprint ' + sha256(key).hexdigest()[:16] + ')')

    while True:
        msg = recvMsg(conn)
        if not msg:
            break

        ct = bytes.fromhex(msg['ct'])
        print('\nReceived ciphertext (hex):', ct.hex()[:64] + '...')

        try:
            plain = gcmDecrypt(key, bytes.fromhex(msg['nonce']), ct, bytes.fromhex(msg['tag']), msg['clientId'].encode())
        except ValueError as err:
            print('Decryption failed:', err)
            continue

        record = json.loads(plain.decode('utf-8'))
        clientId = msg['clientId']
        if clientId not in truststore:
            print('Unknown client, transaction rejected')
            continue

        clientKey = {'n': int(truststore[clientId]['n'], 16), 'e': truststore[clientId]['e']}
        try:
            verify(clientKey, record['txn'].encode(), bytes.fromhex(record['signature']))
        except ValueError:
            print('Invalid signature, transaction rejected')
            continue

        print('Signature verified for', clientId)
        print('Decrypted transaction:', record['txn'])

    conn.close()
    server.close()

if __name__ == '__main__':
    startServer()
