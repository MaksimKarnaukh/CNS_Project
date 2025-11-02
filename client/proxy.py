import datetime
import json
import time

from mitmproxy import http

import sys

sys.path.append("..")  # Adds higher directory to python modules path. (Do not use .. in import)
from encryption import utils, aes, salsa, mac, rsa, key_exchange
import random
import string
import os

SESSION_ID = -1


def request(flow: http.HTTPFlow) -> None:
    global SESSION_ID
    # print("*-------------------| ENTER CLIENT")

    if 'http://cns_flaskr/' != flow.request.url[:18]:  # Checks if the traffic is meant for the falskr website
        return

    # Controls if the session is valid or not
    if not check_valid_session(SESSION_ID):
        # No valid session so perform handshake
        # first send client hello
        certificate_flaskr = client_hello()

        # generate random 100 byte key for encryption
        encryption_key = getRandomString(100).encode()
        # generate random 100 byte key for authentication
        authentication_key = getRandomString(100).encode()
        # create random string
        random_nonce = getRandomString(20)

        # send client ack
        response_flaskr_ack = client_ack(certificate_flaskr, encryption_key, authentication_key, random_nonce)

        auth = response_flaskr_ack.headers["Authorization"]
        auth_info = getAuthorizationInformation(auth)

        _mac = ""
        HeaderNames = ""
        Headers = ""
        headersList = []

        for header, headerValue in response_flaskr_ack.headers.items():
            if str(header) != 'Authorization' and str(header) != 'X-Authorization-Timestamp':
                headersList.append((header, headerValue))

        headersList = sorted(headersList, key=lambda tup: tup[0])

        response_flaskr_ack.headers['Content-Encoding'] = ''
        ciphertext = response_flaskr_ack.content
        for header, headerValue in headersList:
            HeaderNames += header + "; "  # HTTP-Header-Name [ + ";" + HTTP-Header-Name, for all headers in HTTP message]
            Headers += header.lower() + ": " + headerValue.lower() + '\n'  # ... [ + "\n" + Lowercase( HTTP-Header-Name ) + ":" + HTTP-Header-Value, for all headers in HTTP message]

        Headers = Headers[:len(Headers) - 1] if len(Headers) != 0 else Headers

        if auth_info['algorithm'][0] == "hmac":
            StringToAuth = Headers + \
                           "\n" + str(ciphertext)

            _mac = mac.generate_mac_hmac(StringToAuth.encode(), authentication_key.decode('utf-8'),
                                         auth_info['nonce'][0])  # hexstring

        if _mac != auth_info['mac'][0]:
            getNewResponse(datetime.datetime.now().astimezone().strftime("%a, %d %b %Y %H:%M:%S %Z"),
                           auth_info['algorithm'][0], flow, msg=b'Not authorized')
            return

        decrypted = aes.decrypt(ciphertext, encryption_key.decode('utf-8'), random_nonce[:16])

        # print("|-------------------| CLIENT DECRYPTED SESSION :", decrypted)

        session_id = decrypted[:5]
        session_end = decrypted[5:]

        # print("|-------------------| CLIENT SESSION ID: ", session_id)
        # print("|-------------------| CLIENT SESSION END: ", session_end)

        session_id = int(session_id.decode())
        SESSION_ID = session_id
        session_end = float(session_end.decode())

        session = {"encr_key": encryption_key.decode('utf-8'), "auth_key": authentication_key.decode('utf-8'),
                   "end": session_end, "id": session_id}
        with open("sessions/session" + str(SESSION_ID) + ".json", "w") as f:
            json.dump(session, f)

        print("client| encr_key: "+ encryption_key.decode('utf-8') + ", " + "auth_key: "+ "authentication_key, "+ "end: "+ str(session_end)+ ", "+ "id: "+ str(session_id))


    # Check if the current session file is empty, if so, the handshake is still going, so do nothing
    # otherwise, start sharing content with the server
    if check_handshake_succeed(SESSION_ID):
        flow.comment = 'cns_flaskr'  # Somehow indicate the flow is about traffic from cns_flaskr
        encoding = 'aes256cbc'

        if 'Content-Length' in flow.request.headers and int(flow.request.headers['Content-Length']) > 0:
            session_info = get_session_info(SESSION_ID)
            nonce = ''  # Nonce moet 16 bytes zijn voor aes, 8 voor salsa, dit moet zo gegenereerd worden
            plaintext = flow.request.content
            algorithm_name = "hmac"  # auth algorithm

            keyid = str(SESSION_ID)
            encr_key = session_info['encr_key']
            auth_key = session_info['auth_key']

            ciphertext = flow.request.content
            # 1) Encrypts the content of its requests
            if encoding == 'salsa256':
                nonce = getRandomString(8)  # 8-byte nonce (in hex)
                ciphertext = salsa.encrypt(flow.request.content, encr_key, bytes(nonce, encoding='utf-8'))
            elif encoding == 'aes256cbc':
                nonce = getRandomString(16)
                ciphertext = aes.encrypt(flow.request.content, encr_key, nonce)
            elif encoding == 'rsa-oaep':
                nonce = getRandomString(20)
                ciphertext = rsa.encrypt(flow.request.content, 'keys/flaskr_pu', nonce)
                keyid = "flaskr"

            flow.request.content = ciphertext

            # 2) Indicates that it used an encoding if applicable
            flow.request.headers.insert(0, 'Content-Encoding', encoding)

            encryp = "keyid=\"" + str(keyid) + "\"; salt=\"" + str(nonce) + "\""
            flow.request.headers.insert(0, 'Encryption', encryp)
            # 3) Indicates that it can receive a response with a specific encoding
            flow.request.headers['Accept-Encoding'] = encoding

            ### Authorization ###

            nonce = 'b' * 64  # will be overwritten anyway
            HeaderNames = ""
            Headers = ""

            headersList = [(header, headerValue) for header, headerValue in flow.request.headers.items()]
            headersList = sorted(headersList, key=lambda tup: tup[0])

            for header, headerValue in headersList:
                HeaderNames += header + "; "  # HTTP-Header-Name [ + ";" + HTTP-Header-Name, for all headers in HTTP message]
                Headers += header.lower() + ": " + headerValue.lower() + '\n'  # ... [ + "\n" + Lowercase( HTTP-Header-Name ) + ":" + HTTP-Header-Value, for all headers in HTTP message]

            Headers = Headers[:len(Headers) - 1] if len(Headers) != 0 else Headers

            # MAC generation #
            _mac = ""
            if algorithm_name == "sha1":  # Authenticate-then-encrypt
                StringToAuth = flow.request.method + "\n" + \
                               flow.request.headers['Host'] + "\n" + \
                               flow.request.path + "\n" + \
                               Headers + \
                               "\n" + str(plaintext)

                nonce = getRandomString(64)
                _mac = mac.generate_mac_sha1(StringToAuth.encode(), auth_key, nonce)  # mac generated on plaintext
            elif algorithm_name == "hmac":  # Encrypt-then-authenticate

                StringToAuth = flow.request.method + "\n" + \
                               flow.request.headers['Host'] + "\n" + \
                               flow.request.path + "\n" + \
                               Headers + \
                               "\n" + str(ciphertext)

                nonce = getRandomString(128)
                _mac = mac.generate_mac_hmac(StringToAuth.encode(), auth_key,
                                             nonce)  # mac generated on encrypted content

            Authorization = algorithm_name + " " + \
                            "keyid=" + "\"" + keyid + "\"" + "," + \
                            "nonce=" + "\"" + str(nonce) + "\"" + "," + \
                            "headers=" + "\"" + HeaderNames + "\"" + "," + \
                            "mac=" + "\"" + str(_mac) + "\""

            # The HTTP client authenticates the request by adding the following HTTP headers:
            if algorithm_name == "sha1":  # auth-then-encrypt
                flow.request.headers.insert(0, 'Authorization', Authorization)
            elif algorithm_name == "hmac":  # encrypt-then-auth
                flow.request.headers.insert(len(flow.request.headers), 'Authorization', Authorization)
            flow.request.headers.insert(0, 'X-Authorization-Timestamp', str(int(flow.request.timestamp_end)))

        else:
            flow.request.headers['Accept-Encoding'] = encoding
            flow.request.headers.insert(0, 'X-Authorization-Timestamp', str(int(flow.request.timestamp_end)))

    # print("*-------------------| EXIT CLIENT")


def response(flow: http.HTTPFlow) -> None:
    if 'cns_flaskr' not in flow.comment:  # Checks if the traffic is meant for the falskr website
        return

    if 'Encryption' in flow.response.headers:

        auth_timestamp = flow.response.headers['X-Authorization-Timestamp']
        auth = flow.response.headers["Authorization"]
        date = datetime.datetime.now().astimezone().strftime("%a, %d %b %Y %H:%M:%S %Z")

        auth_info = getAuthorizationInformation(auth)

        # Authorization check #
        if int(flow.response.timestamp_end) - int(
                auth_timestamp) > 900 or 'X-Authenticated-Id' in flow.response.headers:
            getNewResponse(date, auth_info['algorithm'], flow, msg=b'Server response not authorized')

        encrypt = flow.response.headers['Encryption']

        keyid = getValue('keyid', encrypt)
        salt = getValue('salt', encrypt)
        nonce = str.encode(salt)
        encoding = flow.response.headers['Content-Encoding']

        path = "sessions/session" + str(keyid)
        session_info = dict()
        with open(path + ".json", "r") as json_file:
            session_info = json.load(json_file)

        encr_key = session_info['encr_key']
        auth_key = session_info['auth_key']

        _mac = ""
        HeaderNames = ""
        Headers = ""
        headersList = []

        for header, headerValue in flow.response.headers.items():
            if str(header) != 'Authorization' and str(header) != 'X-Authorization-Timestamp':
                headersList.append((header, headerValue))

        headersList = sorted(headersList, key=lambda tup: tup[0])

        for header, headerValue in headersList:
            HeaderNames += header + "; "  # HTTP-Header-Name [ + ";" + HTTP-Header-Name, for all headers in HTTP message]
            Headers += header.lower() + ": " + headerValue.lower() + '\n'  # ... [ + "\n" + Lowercase( HTTP-Header-Name ) + ":" + HTTP-Header-Value, for all headers in HTTP message]

        flow.response.headers['Content-Encoding'] = ''
        ciphertext = flow.response.content

        Headers = Headers[:len(Headers) - 1] if len(Headers) != 0 else Headers

        if auth_info['algorithm'][0] == "hmac":
            StringToAuth = Headers + \
                           "\n" + str(ciphertext)
            _mac = mac.generate_mac_hmac(StringToAuth.encode(), auth_key,
                                         auth_info['nonce'][0])  # hexstring

        plaintext = ''

        # 7) Decrypts the request of the client if applicable
        if encoding == 'aes256cbc':
            plaintext = aes.decrypt(ciphertext, encr_key, salt)
            flow.response.content = plaintext

        elif encoding == 'salsa256':
            plaintext = salsa.decrypt(ciphertext, encr_key, nonce)
            flow.response.content = plaintext

        elif encoding == 'rsa-oaep':
            plaintext = rsa.decrypt(ciphertext, 'keys/flaskr_pu', nonce.decode())

        if auth_info['algorithm'][0] == "sha1":
            StringToAuth = Headers + \
                           "\n" + str(plaintext)

            _mac = mac.generate_mac_sha1(StringToAuth.encode(), auth_key,
                                         auth_info['nonce'][0])  # hexstring

        if _mac != auth_info['mac'][0]:
            getNewResponse(date, auth_info['algorithm'][0], flow, msg=b'Server response not authorized')


def getNewResponse(date, algorithm, flow, msg):
    flow.response = http.Response.make(
        401,
        msg,
        {
            "Content-Type": "text/html",
            "Date": date,
            "Connection": 'close',
            "WWW-Authenticate": algorithm,
        },
    )


def getValue(key, encrypt):
    """
    Finds the value (str) of variable key (str) in the string encrypt.
    Used for getting values out of headervalues that consist of (key, value)-elements inside one very long string.
    """
    start = encrypt.find(key) + len(key) + 2
    value = ''
    for i in range(start, len(encrypt)):
        if encrypt[i] != '\"':
            value += encrypt[i]
        else:
            return value


def getAuthorizationInformation(auth: str) -> dict[str, list]:
    """
    Splits the authorization information in pieces and place this in a dictionary
    :param auth: the authorization information
    :return: dictionary of separated information
    """

    auth_info = {}
    key, value = '', ''
    b_key = True
    count = 0
    isHeader = False
    for chr in auth:

        if chr == '\"':
            count += 1

        if count % 2 == 0:
            b_key = False
            isHeader = False

        if chr == ';':
            if key not in auth_info:
                auth_info[key] = []
            auth_info[key].append(value)
            value = ''
            isHeader = True

        elif (chr == ' ' or chr == ',') and not isHeader:
            if len(auth_info) == 0:
                auth_info['algorithm'] = [value]
                value = ''
                key = ''
                continue

            elif key not in auth_info:
                auth_info[key] = []
            if value != ' ':
                auth_info[key].append(value)
            value = ''
            key = ''

        elif chr == '=':
            b_key = True

        else:
            if chr != '\"':
                if b_key or len(auth_info) == 0:
                    value += chr
                else:
                    key += chr

    auth_info[key] = [value]

    return auth_info


def getRandomString(l: int) -> str:  # source: https://pynative.com/python-generate-random-string/
    """
    Just because we have to pass the nonce as a string to the aes encrypt function, this function was made to get a random string of length l.
    :param l: length of string (equals number of bytes)
    :return: random string of length l
    """
    letters = string.ascii_lowercase
    result_str = ''.join(random.choice(letters) for i in range(l))
    return result_str


def check_valid_session(current_session_id: int) -> bool:
    """
    Checks if the session is valid or not.
    A session is valid when there is a session where the timestamp > current_timestamp - 60
    :param current_session_id: indicates the current session id
    :return: that the session is valid or not
    """
    global SESSION_ID
    # First we control that the session id is -1, if so the session is not valid
    # because there is no session created yet.
    if current_session_id == -1:
        # We also generate the first session file with name session0
        # This prevents that there be multiple handshakes at ones
        # We also set the current session id to 0
        SESSION_ID = 0
        generate_session_file(SESSION_ID)
        return False

    # At this point there always must be a session_file with the current id

    # If the session file for the id is still empty then the handshake is still going
    # , but we will return true because we don't want to start a new handshake
    if not check_handshake_succeed(current_session_id): return True

    # If the session file is not empty we control the time and return if the session is valid or not
    # First we get the session info
    session_info = get_session_info(current_session_id)


    # Check the timestamp
    return not (session_info['end'] < float(time.time()) - 5)


def client_hello() -> str:
    """
    performs the client hello.
    :return: the path of the requested certificate of the flaskr
    """
    return key_exchange.request_certificate('keys/cns_flaskr.crt')


def client_ack(certificate_flaskr: str, encryption_key: bytes, authentication_key: bytes,
               random_nonce: str) -> http.Response:
    """
    Performs the client ack.
    :param certificate_flaskr: path to the flaskr his certificate
    :param encryption_key: the random generated encryption key (len 100)
    :param authentication_key: the random generated authentication key (len 100)
    :param random_nonce: the random generated nonce (len 20)
    :return: response of the flaskr ack
    """

    # Checks the certificates, function raises an error if not valid
    if key_exchange.check_certificate(certificate_flaskr, 'keys/ca.crt', 'keys/flaskr_pu.pem'):
        # print("|-------------------| ENTER CLIENT ACK")

        # print("|-------------------| CLIENT, ENCRYPTION KEY\n", encryption_key)
        # print("|-------------------| CLIENT, AUTHENTICATION KEY\n", authentication_key)

        # merge this to getter content = encryption | authentication
        content = encryption_key + authentication_key

        # print("|-------------------| CLIENT, content decrypted:\n", content)

        # print("|-------------------| CLIENT, nonce: ", random_nonce)

        # encrypt the content with rsa
        encrypted_session_keys = rsa.encrypt(content, 'keys/flaskr_pu', random_nonce)

        # print("|-------------------| CLIENT, content encrypted:\n", encrypted_session_keys)

        # add stuff to the headers
        headers = dict()
        headers['Content-Encoding'] = 'rsa-oaep'
        headers['Encryption'] = 'salt=\"' + random_nonce + '\"'

        # sends the session keys to the server and returns the response of the server
        return key_exchange.send_session_key(encrypted_session_keys, headers)


def get_session_info(current_session_id: int) -> dict:
    """
    We read out the json file from the current session and return this as a dictionary
    :param current_session_id: the current session id
    :return: the current session info
    """
    path = "sessions/session" + str(current_session_id) + ".json"
    with open(path, "r") as json_file:
        return json.load(json_file)


def generate_session_file(session_id: int):
    """
    Generates a session file for a given session id
    :param session_id: the session id for generating the file
    """
    path = "sessions/session" + str(session_id) + ".json"
    f = open(path, "w")
    f.close()


def check_handshake_succeed(current_session_id: int) -> bool:
    """
    Checks if the handshake is succeeded, this can be done by checking the current session file
    if this empty the handshake is still going.
    :param current_session_id: the current session id
    :return: true if the file is not empty otherwise false
    """
    path = "sessions/session" + str(current_session_id) + ".json"
    # Checks if the size of the file if 0 bytes, if so then its empty
    return os.stat(path).st_size != 0
