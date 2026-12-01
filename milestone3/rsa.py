import json
import secrets
from hashlib import sha256

def modPow(base, exp, mod):
    result = 1
    base %= mod
    while exp > 0:
        if exp & 1:
            result = result * base % mod
        base = base * base % mod
        exp >>= 1
    return result

def modInverse(a, m):
    oldR, r = a, m
    oldS, s = 1, 0
    while r:
        q = oldR // r
        oldR, r = r, oldR - q * r
        oldS, s = s, oldS - q * s
    return oldS % m

def isPrime(n, rounds=40):
    for p in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]:
        if n % p == 0:
            return n == p
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        x = modPow(secrets.randbelow(n - 3) + 2, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True

def genPrime(bits):
    while True:
        n = secrets.randbits(bits) | (3 << (bits - 2)) | 1
        if isPrime(n):
            return n

def genKeys(bits=2048):
    e = 65537
    while True:
        p = genPrime(bits // 2)
        q = genPrime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e != 0:
            return {'n': p * q, 'e': e, 'd': modInverse(e, phi)}

def sign(key, message):
    h = int.from_bytes(sha256(message).digest(), 'big')
    return modPow(h, key['d'], key['n']).to_bytes(256, 'big')

def verify(key, message, signature):
    h = int.from_bytes(sha256(message).digest(), 'big')
    if modPow(int.from_bytes(signature, 'big'), key['e'], key['n']) != h:
        raise ValueError('Invalid signature')

def saveKey(key, path):
    with open(path, 'w') as f:
        json.dump({k: hex(v) for k, v in key.items()}, f, indent=2)

def loadKey(path):
    with open(path) as f:
        return {k: int(v, 16) for k, v in json.load(f).items()}
