import json
import os
from rsa import genKeys, sign, verify, saveKey

FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'pki')
CA_NAME = 'Legacy Bank Root CA'
SERVER_NAME = 'Legacy Bank Mainframe'
CLIENT_ID = 'client01'

def pkiFile(name):
    return os.path.join(FOLDER, name)

def certBytes(body):
    return json.dumps(body, sort_keys=True).encode('utf-8')

def makeCert(subject, key, caKey):
    body = {'subject': subject, 'issuer': CA_NAME, 'n': hex(key['n']), 'e': key['e']}
    return {'body': body, 'signature': sign(caKey, certBytes(body)).hex()}

def certKey(cert):
    return {'n': int(cert['body']['n'], 16), 'e': cert['body']['e']}

def verifyCert(cert, caCert, name):
    if cert['body']['subject'] != name or cert['body']['issuer'] != CA_NAME:
        raise ValueError('wrong certificate name or issuer')
    verify(certKey(caCert), certBytes(cert['body']), bytes.fromhex(cert['signature']))

def saveJson(data, name):
    with open(pkiFile(name), 'w') as f:
        json.dump(data, f, indent=2)

def loadJson(name):
    with open(pkiFile(name)) as f:
        return json.load(f)

if __name__ == '__main__':
    os.makedirs(FOLDER, exist_ok=True)

    print('Generating CA key...')
    caKey = genKeys()
    saveKey(caKey, pkiFile('ca_key.json'))
    saveJson(makeCert(CA_NAME, caKey, caKey), 'ca_cert.json')

    print('Generating server key...')
    serverKey = genKeys()
    saveKey(serverKey, pkiFile('server_key.json'))
    saveJson(makeCert(SERVER_NAME, serverKey, caKey), 'server_cert.json')

    print('Generating client key...')
    clientKey = genKeys()
    saveKey(clientKey, pkiFile('client_key.json'))
    saveJson({CLIENT_ID: {'n': hex(clientKey['n']), 'e': clientKey['e']}}, 'truststore.json')

    print('Done, files saved in', FOLDER)
