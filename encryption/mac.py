
import hashlib
from Crypto.Hash import SHA1

# Return mac as str in hex format generated with SHA-1
def generate_mac_sha1(content: bytes, key: str, nonce: str) -> str:

    # test:
    # key = 'axxgjjpvnon&d'
    # nonce = 'b'*64 # x = the needed amount of bytes in the nonce.
    # content = 'my email address is: xx@uantwerpen.be'

    # algorithm start
    KNC = key + nonce + content.decode('utf-8') # concatenate key, nonce and content
    KNC = str.encode(KNC)

    h = SHA1.new()
    h.update(KNC) # H(K + N + C)

    return h.hexdigest()


# Return mac as str in hex format generated with HMAC-SHA512
def generate_mac_hmac(content: bytes, key: str, nonce: str) -> str:

    # test:
    # key = 'axxgjjpvnon&d'
    # nonce = 'b' * 128
    # content = b'my email address is: xx@uantwerpen.be'

    # algorithm start
    b = 1024
    while len(nonce) < int(b / 8): # in case nonce is too short
        nonce += nonce
    nonce = nonce[0:b]
    ### STEP 1 ###
    # fixing the key (size)
    key = str.encode(key)
    if len(key) > b / 8:
        key = hashlib.sha512(key).digest()
    if len(key) < b / 8:  # assuming key is in bytes
        diff = int(b / 8) - len(key)
        key += b"\0" * diff

    kPadded = int.from_bytes(key, 'big')
    opad = '5c' * int(b / 8)  # 01011100 (5c in hex) repeated b/8 times
    ipad = '36' * int(b / 8)  # 00110110 (36 in hex) repeated b/8 times
    ### STEP 2 ###
    Si = kPadded ^ int(ipad, 16)  # = Si
    ### STEP 3 ###
    firstHashInput = Si.to_bytes(int(b / 8), 'big') + nonce.encode() + content
    ### STEP 4 ###
    firstHashOutput = hashlib.sha512(firstHashInput).digest()
    ### STEP 5 ###
    So = kPadded ^ int(opad, 16)  # = So
    ### STEP 6 ###
    secondHashOutput = So.to_bytes(int(b / 8), 'big') + firstHashOutput
    ### STEP 7 ###
    hmac = hashlib.sha512(secondHashOutput).hexdigest()
    return hmac



