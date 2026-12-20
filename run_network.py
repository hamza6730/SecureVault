import ssl
from app import app

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_2

context.load_cert_chain(
    "tls/server.crt",
    "tls/server.key"
)

app.run(
    host="192.168.1.3",
    port=5443,
    ssl_context=context,
    debug=False
)
