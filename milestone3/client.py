import json
import secrets
import socket
import struct
from rsa import loadKey, sign, verify
from dh import genDhKeys, sharedSecret
from hashlib import sha256
from aes import gcmEncrypt
from pki import pkiFile, loadJson, verifyCert, certKey, SERVER_NAME, CLIENT_ID

HOST = '127.0.0.1'
PORT = 5000

def getAmount():
    while True:
        value = input('Amount (EGP, empty to finish): ').strip()

        if value == '':
            return None

        if not value.isascii() or not value.isdigit():
            print('Enter numbers only, without spaces or symbols')
            continue

        if not any(digit != '0' for digit in value):
            print('Amount must be greater than zero')
            continue

        return value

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

def startClient():
    clientKey = loadKey(pkiFile('client_key.json'))
    caCert = loadJson('ca_cert.json')

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.connect((HOST, PORT))
            hello = recvMsg(client)

            try:
                verifyCert(hello['cert'], caCert, SERVER_NAME)
                verify(certKey(hello['cert']), str(hello['dh']).encode(), bytes.fromhex(hello['signature']))
            except ValueError as err:
                print('Server verification failed:', err)
                sendMsg(client, {'error': str(err)})
                return
            print('Server certificate and DH signature verified')

            dhPrivate, dhPublic = genDhKeys()
            sendMsg(client, {'dh': dhPublic})
            secret = sharedSecret(dhPrivate, hello['dh'])
            key = sha256(str(secret).encode()).digest()
            print('Session key created (fingerprint ' + sha256(key).hexdigest()[:16] + ')')

            while True:
                amount = getAmount()
                if amount is None:
                    break

                txn = CLIENT_ID + ' sends ' + amount + ' EGP'
                signature = sign(clientKey, txn.encode())
                plain = json.dumps({'txn': txn, 'signature': signature.hex()}).encode('utf-8')

                nonce = secrets.token_bytes(12)
                ct, tag = gcmEncrypt(key, nonce, plain, CLIENT_ID.encode())
                sendMsg(client, {'clientId': CLIENT_ID, 'nonce': nonce.hex(), 'ct': ct.hex(), 'tag': tag.hex()})
                print('Ciphertext (hex):', ct.hex()[:64] + '...')
                print('Signed and encrypted transaction sent to server')
    except OSError as err:
        print('Connection failed:', err)

if __name__ == '__main__':
    startClient()
