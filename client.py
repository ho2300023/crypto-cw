import socket
import struct
from des import encryptECB

SECRET_KEY = b'LegacyBk'
HOST = '127.0.0.1'
PORT = 5000

def getAmount():
    while True:
        value = input('Amount (EGP): ').strip()

        if not value.isascii() or not value.isdigit():
            print('Enter numbers only, without spaces or symbols')
            continue

        if not any(digit != '0' for digit in value):
            print('Amount must be greater than zero')
            continue

        return value

def startClient():
    amount = getAmount()

    ciphertext = encryptECB(amount.encode('utf-8'), SECRET_KEY)
    print('Ciphertext (hex):', ciphertext.hex())

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.connect((HOST, PORT))
            client.sendall(struct.pack('!I', len(ciphertext)) + ciphertext)
            print('Encrypted transaction sent to server')
    except OSError as err:
        print('Connection failed:', err)

if __name__ == '__main__':
    startClient()