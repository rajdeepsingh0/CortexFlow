Only needed if the LLM test says CERTIFICATE_VERIFY_FAILED (college/office Wi-Fi, VPN or antivirus that re-signs HTTPS).
1. Get your network's root certificate as a PEM file (text starting with -----BEGIN CERTIFICATE-----) and save it here as ca.pem.
   In Chrome: open https://api.anthropic.com -> padlock -> Connection is secure -> Certificate -> Details -> pick the TOP certificate
   in the chain -> Export as Base-64 encoded X.509 (.pem/.crt).
2. In .env add:  CORTEXFLOW_CA_BUNDLE=/app/certs/ca.pem
3. Run start.bat again (it rebuilds the image).
Never put your API key in this folder.
