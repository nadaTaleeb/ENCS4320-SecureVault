import unicodedata
import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from credentials.sha256 import sha256
key_len=32
class value:
    username:str
    p_key:bytes
    code:str
    def __init__(self,username,p_key,code):
        self.username=username
        self.p_key=p_key
        self.code=code
class memory:
    def __init__(self):
        self.values={}
    def is_in(self,username):
        return username in self.values
    def get(self,username):
        return self.values.get(username)
    def value(self,username,p_key,code):
        self.values[username]=value(username,p_key,code)
    def change_detect(self,username,p_key):
        current=self.values.get(username)
        if current is None:
            return "new"
        if current.p_key==p_key:
            return "match"
        else:
            return "key changed"

# turning the username in byte strings 
# we do it to normalize the encoding of the name so that the same inputs give us the same code
def encode_username(name):
    n=unicodedata.normalize("NFC",name)
    r=n.encode("utf-8")
    if len(r)>0xFFFF:
        raise ValueError("username is too long")
    return len(r).to_bytes(2,"big")+r #this prevents different variable lenght concat 
#ensures the key length is fixed
def encode_pkey(pkey):
    if len(pkey)!=key_len:
        raise ValueError(...)
    return len(pkey).to_bytes(2,"big")+pkey
def varification_code(pk_a,id_a,pk_b,id_b):
    enc_pk_a=encode_pkey(pk_a)
    enc_pk_b=encode_pkey(pk_b)
    enc_id_a=encode_username(id_a)
    enc_id_b=encode_username(id_b)
    min_pk,max_pk=sorted((enc_pk_a,enc_pk_b))
    min_id,max_id=sorted((enc_id_a,enc_id_b))
    #we determine the ordering based on the min and max so the code is symmetric
    #code(A,B) will equal code(B,A)
    h=sha256(min_pk+max_pk+min_id+max_id)
    value = int.from_bytes(h[:3], "big") >> 4   # top 20 bits
    value %= 1_000_000
    s = f"{value:06d}"
    return f"{s[:3]} {s[3:]}"



