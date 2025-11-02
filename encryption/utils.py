import random
import string
import time
from mitmproxy import http



def example_function():
    pass


def get_preshared_key(path) -> str:
    with open(path, 'r') as f:
        return f.read()

