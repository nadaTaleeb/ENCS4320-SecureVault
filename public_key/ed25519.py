P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
_d = (-121665 * pow(121666, P - 2, P)) % P
_gy = (4 * pow(5, P - 2, P)) % P

def recover_x(y, sign):
    yy = (y * y) % P
    u = (yy - 1) % P
    v = (_d * yy + 1) % P
    x = pow(u * pow(v, P - 2, P) % P, (P + 3) // 8, P)
    if (x * x - u * pow(v, P - 2, P)) % P != 0:
        x = (x * pow(2, (P - 1) // 4, P)) % P
    if (x * x - u * pow(v, P - 2, P)) % P != 0:
        raise ValueError("Point is not on curve")
    if (x & 1) != sign:
        x = P - x
    return x


_gx=recover_x(_gy,0)

def addition(p1,p2):
    x1,y1=p1
    x2,y2=p2
    #identity handling 
    if x1==0 and y1==1: #if p1 is an identity 
        return p1
    if x2==0 and y2==1: #if p2 is an identity
        return p1
    temp=(_d*x1*x2*y1*y2)%P
    temp1=(1+temp,P-2,P)
    temp2=(1-temp,P-2,P)
    x3=(x1*y2+x2*y1)%P*temp1%P
    y3=(y1*y2+x1*x2)%P*temp2%P
    return (x3,y3)
def double(p1):
    return addition(p1,p1)
def mult(k,point):
    result=(0,1)
    current=point
    while k>0:
        if k & 1:
            result=addition(result,current)
        current=double(current)
        k>>=1
    return result


def encode(p):
    x,y=p
    b=bytearray((y%P).to_bytes(32,"little"))
    b[31] |= (x&1)<<7
    return bytes(b)
def decode(data):
    b=bytearray(b)
    sign =(b[31]&0x80)>>7
    b[31]&=0x7F
    y=int.from_bytes(b,"little")
    x=recover_x(y,sign)
    return(x,y)
