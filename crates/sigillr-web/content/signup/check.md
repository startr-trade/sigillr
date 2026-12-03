## Check that it works {#check}

Open `https://{{host}}/` in the browser where you imported the certificate and choose the certificate if the browser asks. You land on the sign-up page the first time, or on your account page if you are already registered.

If the site answers "No certificate", the browser did not send one. A browser does not offer an expired certificate, so with only an expired one you see this answer: make a new certificate.

The service accepts an ECDSA P-256 or P-384 key, or RSA of at least 2048 bits, and does not store the certificate's subject.

You can also check from a terminal, without a browser. The first command shows which page your certificate leads to: a redirect to `/signup` means it is not registered yet, a redirect to `/me` means it is. The second shows the permanence notice, which you must read before registering, because what is published stays published. The third registers the certificate, with the notice's version and hash from the second.

```sh
# which page does this certificate lead to? 303 to /signup: not registered yet; 303 to /me: registered
curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' --cert sigillr-cert.pem --key sigillr-key.pem https://{{host}}/
# read the permanence notice, then register (it is published and permanent: read it first)
curl -sS -H 'Accept: application/json' https://{{host}}/notice/permanence
curl -sS --cert sigillr-cert.pem --key sigillr-key.pem -H 'Content-Type: application/json' \
  -d '{"user_id":"<your user_id>","notice_version":<version>,"notice_sha256":"<sha256>"}' https://{{host}}/signup
```

The guide page "Registering and logging in" gives the rules for a user_id.
