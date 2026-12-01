import requests

url = "http://127.0.0.1:8000"
response = requests.get(url)

print(f"Status: {response.status_code}")
for name, value in response.headers.items():
    print(f"{name}: {value}")

security_headers = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",

]

for header in security_headers:
    if header in response.headers:
        print(f"[OK]      {header}")
    else:
        print(f"[PUUTTUU] {header}")