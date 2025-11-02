import json

from mitmproxy import http

import sys
import time
import datetime
import random
import string

sys.path.append("..")  # Adds higher directory to python modules path. (Do not use .. in import)
from encryption import utils, aes, salsa, mac, rsa, key_exchange

SESSION_ID = 0

def request(flow: http.HTTPFlow) -> None:
    global SESSION_ID

    # print("*-------------------| ENTER FLASKR")
    if 'http://cns_flaskr/' != flow.request.url[:18]:  # Checks if the traffic is meant for the falskr website
        return

    elif 'http://cns_flaskr/client_hello' == flow.request.url:
        # print("|-------------------| ENTER HELLO FLASKR")
        flow.response = key_exchange.create_certificate_response()
        # print("|-------------------| EXIT HELLO FLASKR")
        return

    elif 'http://cns_flaskr/client_ack' == flow.request.url:
        # Server Ack
        # print("|-------------------| ENTER FLASKR ACK")
        encrypt = flow.request.headers['Encryption']
        # print("|-------------------| FLASKR encryption: ", encrypt)

        encoding = flow.request.headers['Content-Encoding']
        # print("|-------------------| FLASKR encoding: ", encoding)
        nonce = getValue('salt', encrypt)
        # print("|-------------------| FLASKR nonce: ", nonce)
        flow.request.headers['Content-Encoding'] = ""
        encrypted_session_keys = flow.request.content
        # print("|-------------------| FLASKR, content encrypted:\n", encrypted_session_keys)
        content = rsa.decrypt(flow.request.content, 'keys/cns_flaskr_pri', nonce)
        print("|-------------------| FLASKR, content decrypted:\n", content)
        decode = content.decode('utf-8')

        encryption_key = decode[:100]
        authentication_key = decode[100:]
        # print("|-------------------| FLASKR, encryption_key:\n", encryption_key)
        # print("|-------------------| FLASKR, authentication_key:\n", authentication_key)

        # nog session id en session end meegeven
        session_end = float(time.time())
        session_id = SESSION_ID % 5
        SESSION_ID += 1
        content = key_exchange.create_acknowledgement_response(session_id, session_end)

        # print("|-------------------| FLASKR SESSION END: ", session_end)
        # print("|-------------------| FLASKR SESSION ID: ", session_id)
        # print("|-------------------| FLASKR NEW CONTENT: ", content)
        encrypted = aes.encrypt(content.content, encryption_key, nonce[:16])
        # print("|-------------------| FLASKR ENCRYPT NEW CONTENT: \n", encrypted)

        flow.response = content
        flow.response.content = encrypted
        flow.response.headers['Content-Encoding'] = 'aes256cbc'
        flow.response.headers['Encryption'] = encrypt
        # Adding authentication
        HeaderNames = ""
        Headers = ""

        headersList = [(header, headerValue) for header, headerValue in flow.response.headers.items()]
        headersList = sorted(headersList, key=lambda tup: tup[0])

        for header, headerValue in headersList:
            HeaderNames += header + "; "  # HTTP-Header-Name [ + ";" + HTTP-Header-Name, for all headers in HTTP message]
            Headers += header.lower() + ": " + headerValue.lower() + '\n'  # ... [ + "\n" + Lowercase( HTTP-Header-Name ) + ":" + HTTP-Header-Value, for all headers in HTTP message]

        Headers = Headers[:len(Headers) - 1] if len(Headers) != 0 else Headers

        StringToAuth = Headers + \
                       "\n" + str(encrypted)

        nonce = getRandomString(128)
        _mac = mac.generate_mac_hmac(StringToAuth.encode(), authentication_key, nonce)  # mac generated on encrypted content

        Authorization = "hmac" + " " + \
                        "keyid=" + "\"" + str(SESSION_ID) + "\"" + "," + \
                        "nonce=" + "\"" + str(nonce) + "\"" + "," + \
                        "headers=" + "\"" + HeaderNames + "\"" + "," + \
                        "mac=" + "\"" + str(_mac) + "\""

        flow.response.headers.insert(len(flow.response.headers), 'Authorization', Authorization)
        flow.response.headers.insert(0, 'X-Authorization-Timestamp', str(int(flow.response.timestamp_end)))

        session = {"encr_key": encryption_key, "auth_key": authentication_key, "end": session_end, "id": session_id}
        with open("sessions/session" + str(session_id) + ".json", "w") as f:
            json.dump(session, f)

        print("flaskr| encr_key: "+ encryption_key + ", " + "auth_key: "+ "authentication_key, "+ "end: "+ "session_end, "+ "id: "+ str(session_id))

        # print("|-------------------| EXIT FLASKR ACK")
        return

    else:

        auth_timestamp = None
        date = None
        if 'X-Authorization-Timestamp' in flow.request.headers:

            auth_timestamp = flow.request.headers['X-Authorization-Timestamp']
            date = datetime.datetime.now().astimezone().strftime("%a, %d %b %Y %H:%M:%S %Z")

        if 'Encryption' in flow.request.headers:

            auth = flow.request.headers["Authorization"]

            auth_info = getAuthorizationInformation(auth)
            # Authorization check  #
            if int(flow.request.timestamp_end) - int(auth_timestamp) > 900 or 'X-Authenticated-Id' in flow.request.headers:
                getNewResponse(date, auth_info['algorithm'], flow, msg=b'Not authorized')

            # Edit the content of the http requests (headers, cookies and content)
            encrypt = flow.request.headers['Encryption']

            keyid = getValue('keyid', encrypt)
            salt = getValue('salt', encrypt)
            nonce = str.encode(salt)
            encoding = flow.request.headers['Content-Encoding']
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

            for header, headerValue in flow.request.headers.items():
                if str(header) != 'Authorization' and str(header) != 'X-Authorization-Timestamp':
                    headersList.append((header, headerValue))

            headersList = sorted(headersList, key=lambda tup: tup[0])

            flow.request.headers['Content-Encoding'] = ''
            ciphertext = flow.request.content
            for header, headerValue in headersList:
                HeaderNames += header + "; "  # HTTP-Header-Name [ + ";" + HTTP-Header-Name, for all headers in HTTP message]
                Headers += header.lower() + ": " + headerValue.lower() + '\n'  # ... [ + "\n" + Lowercase( HTTP-Header-Name ) + ":" + HTTP-Header-Value, for all headers in HTTP message]

            Headers = Headers[:len(Headers) - 1] if len(Headers) != 0 else Headers

            if auth_info['algorithm'][0] == "hmac":
                StringToAuth = flow.request.method + "\n" + \
                               flow.request.headers['Host'] + "\n" + \
                               flow.request.path + "\n" + \
                               Headers + \
                               "\n" + str(ciphertext)
                _mac = mac.generate_mac_hmac(StringToAuth.encode(), auth_key,
                                             auth_info['nonce'][0])  # hexstring

            plaintext = ''
            # 4) Decrypts the request of the client if applicable
            if encoding == 'aes256cbc':
                plaintext = aes.decrypt(ciphertext, encr_key, salt)
                flow.request.content = plaintext

            elif encoding == 'salsa256':
                plaintext = salsa.decrypt(ciphertext, encr_key, nonce)
                flow.request.content = plaintext

            elif encoding == 'rsa-oaep':
                plaintext = rsa.decrypt(ciphertext, encr_key, "")
                flow.request.content = plaintext

            if auth_info['algorithm'][0] == "sha1":
                StringToAuth = flow.request.method + "\n" + \
                               flow.request.headers['Host'] + "\n" + \
                               flow.request.path + "\n" + \
                               Headers + \
                               "\n" + str(plaintext)
                _mac = mac.generate_mac_sha1(StringToAuth.encode(), auth_key,
                                             auth_info['nonce'][0])  # hexstring

            if _mac != auth_info['mac'][0]:
                getNewResponse(date, auth_info['algorithm'][0], flow, msg=b'Not authorized')

        if 'Accept-Encoding' in flow.request.headers and 'X-Authorization-Timestamp' in flow.request.headers:
            if int(flow.request.timestamp_end) - int(auth_timestamp) > 900 or 'X-Authenticated-Id' in flow.request.headers:
                getNewResponse(date, 'None', flow, msg=b'Not authorized')


    flow.comment = 'cns_flaskr'  # Somehow indicate the flow is about traffic from cns_flaskr
    # If the traffic is meant for the flaskr website, redirect it to the webserver (reverse proxy)
    flow.request.host = 'localhost'  # Important do not delete
    flow.request.port = 5000  # Important do not delete
    #     print("*-------------------| EXIT FLASKR")


def response(flow: http.HTTPFlow) -> None:
    if 'cns_flaskr' not in flow.comment:  # Checks if the traffic is meant for the falskr website
        return

    if 'Encryption' in flow.request.headers:

        auth = flow.request.headers["Authorization"]
        auth_info = getAuthorizationInformation(auth)
        algorithm_name = auth_info['algorithm'][0]  # auth algorithm

        # 5) Can accept the requested encoding by the client
        accept_encoding = flow.request.headers['Accept-Encoding']
        encrypt = flow.request.headers['Encryption']

        keyid = getValue('keyid', encrypt)
        salt = getValue('salt', encrypt)
        nonce = str.encode(salt)
        path = "sessions/session" + str(keyid)
        session_info = dict()
        with open(path + ".json", "r") as json_file:
            session_info = json.load(json_file)

        encr_key = session_info['encr_key']
        auth_key = session_info['auth_key']

        ciphertext = None
        plaintext = flow.response.content
        # 6) Encrypts the response if an encoding is requested
        if accept_encoding == "aes256cbc":
            ciphertext = aes.encrypt(flow.response.content, encr_key, salt)
            flow.response.content = ciphertext
            flow.response.headers.insert(0, 'Encryption', encrypt)
            flow.response.headers.insert(0, 'Content-Encoding', accept_encoding)

        elif accept_encoding == 'salsa256':
            ciphertext = salsa.encrypt(flow.response.content, encr_key, (nonce))
            flow.response.content = ciphertext
            flow.response.headers.insert(0, 'Encryption', encrypt)
            flow.response.headers.insert(0, 'Content-Encoding', accept_encoding)

        elif accept_encoding == 'rsa-oaep':
            ciphertext = rsa.encrypt(flow.response.content, encr_key, salt)
            flow.response.content = ciphertext
            flow.response.headers.insert(0, 'Encryption', encrypt)
            flow.response.headers.insert(0, 'Content-Encoding', accept_encoding)

        HeaderNames = ""
        Headers = ""

        headersList = [(header, headerValue) for header, headerValue in flow.response.headers.items()]
        headersList = sorted(headersList, key=lambda tup: tup[0])

        for header, headerValue in headersList:
            HeaderNames += header + "; "  # HTTP-Header-Name [ + ";" + HTTP-Header-Name, for all headers in HTTP message]
            Headers += header.lower() + ": " + headerValue.lower() + '\n'  # ... [ + "\n" + Lowercase( HTTP-Header-Name ) + ":" + HTTP-Header-Value, for all headers in HTTP message]

        Headers = Headers[:len(Headers) - 1] if len(Headers) != 0 else Headers

        # MAC generation #
        _mac = ""
        if algorithm_name == "sha1":  # Authenticate-then-encrypt
            StringToAuth = Headers + \
                           "\n" + str(plaintext)
            _mac = mac.generate_mac_sha1(StringToAuth.encode(), auth_key,
                                         auth_info['nonce'][0])  # mac generated on plaintext
        elif algorithm_name == "hmac":  # Encrypt-then-authenticate

            StringToAuth = Headers + \
                           "\n" + str(ciphertext)

            _mac = mac.generate_mac_hmac(StringToAuth.encode(), auth_key,
                                         auth_info['nonce'][0])  # mac generated on encrypted content


        Authorization = algorithm_name + " " + \
                        "keyid=" + "\"" + auth_info['keyid'][0] + "\"" + "," + \
                        "nonce=" + "\"" + str(auth_info['nonce'][0]) + "\"" + "," + \
                        "headers=" + "\"" + HeaderNames + "\"" + "," + \
                        "mac=" + "\"" + str(_mac) + "\""

        if algorithm_name == "sha1":  # auth-then-encrypt
            flow.response.headers.insert(0, 'Authorization', Authorization)
        elif algorithm_name == "hmac":  # encrypt-then-auth
            flow.response.headers.insert(len(flow.response.headers), 'Authorization', Authorization)
        flow.response.headers.insert(0, 'X-Authorization-Timestamp', str(int(flow.response.timestamp_end)))

    elif 'Accept-Encoding' in flow.request.headers:

        algorithm_name = "sha1"

        # 5) Can accept the requested encoding by the client
        encoding = flow.request.headers['Accept-Encoding']
        keyid = str((SESSION_ID-1) % 5)
        path = "sessions/session" + str(keyid)
        session_info = dict()
        with open(path + ".json", "r") as json_file:
            session_info = json.load(json_file)

        encr_key = session_info['encr_key']
        auth_key = session_info['auth_key']

        ciphertext = None
        # 6) Encrypts the response if an encoding is requested
        plaintext = flow.response.content
        if encoding == 'salsa256':
            nonce = getRandomString(8)  # 8-byte nonce (in hex)
            ciphertext = salsa.encrypt(flow.response.content, encr_key, bytes(nonce, encoding='utf-8'))
            encryp = "keyid=\"" + str(keyid) + "\"; salt=\"" + str(nonce) + "\""
            flow.response.headers.insert(0, 'Encryption', encryp)

        elif encoding == 'aes256cbc':
            nonce = getRandomString(16)
            ciphertext = aes.encrypt(flow.response.content, encr_key, nonce)
            encryp = "keyid=\"" + str(keyid) + "\"; salt=\"" + str(nonce) + "\""
            flow.response.headers.insert(0, 'Encryption', encryp)

        elif encoding == 'rsa-oaep':
            nonce = getRandomString(16)
            ciphertext = aes.encrypt(flow.response.content, encr_key, nonce)
            keyid = "client"
            encryp = "keyid=\"" + str(keyid) + "\"; salt=\"" + str(nonce) + "\""
            flow.response.headers.insert(0, 'Encryption', encryp)

        flow.response.content = ciphertext

        flow.response.headers.insert(0, 'Content-Encoding', encoding)

        nonce = 'b' * 64
        HeaderNames = ""
        Headers = ""

        headersList = [(header, headerValue) for header, headerValue in flow.response.headers.items()]
        headersList = sorted(headersList, key=lambda tup: tup[0])

        for header, headerValue in headersList:
            HeaderNames += header + "; "  # HTTP-Header-Name [ + ";" + HTTP-Header-Name, for all headers in HTTP message]
            Headers += header.lower() + ": " + headerValue.lower() + '\n'  # ... [ + "\n" + Lowercase( HTTP-Header-Name ) + ":" + HTTP-Header-Value, for all headers in HTTP message]

        Headers = Headers[:len(Headers) - 1] if len(Headers) != 0 else Headers

        # MAC generation #
        _mac = ""
        if algorithm_name == "sha1":  # Authenticate-then-encrypt
            StringToAuth = Headers + \
                           "\n" + str(plaintext)

            nonce = getRandomString(64)
            _mac = mac.generate_mac_sha1(StringToAuth.encode(), auth_key,
                                         nonce)  # mac generated on plaintext

        elif algorithm_name == "hmac":  # Encrypt-then-authenticate

            StringToAuth = Headers + \
                           "\n" + str(ciphertext)
            nonce = getRandomString(128)
            _mac = mac.generate_mac_hmac(StringToAuth.encode(), auth_key,
                                         nonce)  # mac generated on encrypted content

        Authorization = algorithm_name + " " + \
                        "keyid=" + "\"" + keyid + "\"" + "," + \
                        "nonce=" + "\"" + str(nonce) + "\"" + "," + \
                        "headers=" + "\"" + HeaderNames + "\"" + "," + \
                        "mac=" + "\"" + str(_mac) + "\""

        print('Authorization: ' + Authorization)

        if algorithm_name == "sha1":  # auth-then-encrypt
            flow.response.headers.insert(0, 'Authorization', Authorization)
        elif algorithm_name == "hmac":  # encrypt-then-auth
            flow.response.headers.insert(len(flow.response.headers), 'Authorization', Authorization)
        flow.response.headers.insert(0, 'X-Authorization-Timestamp', str(int(flow.response.timestamp_end)))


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
