# Registering and logging in

You register by logging in with a certificate. The site reads the certificate your browser
presents, takes its public key, and binds that key to a `user_id` you choose. After that, the same
certificate logs you in. Sigillr never sees your private key.

<figure class="diagram">
{{#include diagrams/registration.svg}}
<figcaption>From certificate to registered identity: six steps, and nothing is published before you acknowledge the notice.</figcaption>
</figure>


If your browser presents a certificate that is not registered yet, the site says so and offers to register it. If it presents none, it says that too.

![The page for a certificate that is not registered, with a link to register it](images/screens/not-registered-1280.png)

When the browser presents no certificate at all, the site shows this page instead:

![The page shown when the browser presents no certificate](images/screens/no-certificate-1280.png)

## Making a certificate

For a try-out, make a self-signed certificate
with `openssl`, as the quickstart does:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out client.key
openssl req -new -x509 -key client.key -subj "/CN=my test certificate" -days 30 -sha256 -out client.crt
```

Keep `client.key` private. Load the key and certificate into your browser (as a PKCS#12 file made
with `openssl pkcs12 -export`), or pass them to `curl` with `--cert` and `--key`. The
[quickstart](quickstart.md) does exactly this and signs up for you. This recipe is short-lived on purpose; [Making a certificate](certificates.md) shows how to make one to keep, on each system.

Nothing of a certificate's subject or alternative names is stored, logged or published: not the
name, not an email address. Sigillr keeps the public key, its validity and the issuing CA's name.
Use a subject that says nothing about you.

## Which certificates are accepted

- Self-signed certificates, always.
- Certificates from the operator's own certificate authorities, if the operator set them up.
- Certificates that public certificate authorities issue to persons, under the public roots
  built into the binary. The sign-up page tells you when yours is one of these.

The operator can turn the public roots off. See [Configuration](configuration.md) for the exact
rules, such as which key usages are refused.

## Registering

1. Open the sign-up page on the instance's login address with your certificate. The browser asks
   which certificate to present. The page shows the fingerprint of the key it will register.
2. Read the notice. Everything you publish stays in the public history permanently, and you must
   acknowledge it before anything is published. See [What you publish is permanent](permanence.md).
3. Enter a `user_id`: 3 to 32 characters, the letters `a` to `z`, digits and single hyphens. It is
   public, permanent and never reused. You may add a pseudonym. Names that look like an email
   address are refused: see [Choosing a user_id and pseudonym](choosing-a-user-id.md).
4. Choose the kind: a person, or an organisation. An organisation also needs an invite code,
   which any existing identity can issue on its account page. The code is used once and is
   never published. Do not use a legal name as an organisation's pseudonym.
5. Choose **Register**.

The instance then holds your registration as provisional: nothing is published yet. Log in again from a day later (`SIGILLR_PROVISIONAL_CONFIRM_AFTER`), or add a second key, and
the binding is published. A registration not published within 7 days is deleted, and its
`user_id` is freed unless it was used, by a sign-in somewhere or a lookup. Until then your account
page says when it publishes and offers to cancel it. You are offered [two-factor](two-factor.md)
next.

<figure class="diagram">
{{#include diagrams/identity-life.svg}}
<figcaption>The life of an identity.</figcaption>
</figure>

## Logging in

Open the instance's login address with the same certificate. The browser presents it and the site
recognises its key; there is no password. The second factor is never asked for at login: it
exists to recover the identity when the certificate is lost. Your account page, `/me`, lists your `user_id`, each key with its status and
validity, and any key waiting for confirmation.

If you lose the certificate, see [Recovering an identity](recovery.md).

## Adding a key

To bind a second certificate to the same identity, you use a ticket. A ticket needs two certificates:
one already registered, and the new one.

![The page after choosing Add a key: a ticket and a code to claim from the new certificate](images/screens/add-key-ticket-1280.png)

The new certificate then opens the claim page, which you reach after the ticket is shown:

![The claim page, where the new certificate enters the ticket and the code](images/screens/claim-a-key-1280.png)

1. With the registered certificate, open your account page and choose **Add a key**. The page shows
   a ticket and a code. They are valid once and for a short time (`SIGILLR_KEY_TICKET_TTL`, 10
   minutes by default).
2. In a browser profile that holds the new certificate, open the claim page, `/keys/claim`, and
   enter the ticket and the code. The page shows the new key's fingerprint.
3. Go back to the browser with the registered certificate. The account page now lists the new key
   under "Keys waiting for confirmation". Read the notice, then choose **Confirm**, or **Reject**
   if you did not start this.

Only after you confirm is the new key published as yours.

## Renewing a key

When a certificate authority reissues your certificate over the same key, the key is already
registered; only its validity changes. When you log in with the renewed certificate, your account
page says so and offers **Record the new validity**. The next page shows the recorded end of
validity, the new one and, if the issuer changed, the old and new issuer. Recording it publishes
the new end of validity (and a new issuer) permanently. Nothing else of the certificate is
published.

A certificate with a new key is a different key: add it as described above.

## When a CA puts a certificate on hold or revokes it

For a certificate that a CA issued, Sigillr asks the CA (OCSP, then CRL) whether it is still good,
and it fails closed.

- If the CA puts the certificate **on hold**, the key shows as suspended and you cannot log in with
  it. Nothing is published, because a hold can be lifted. If the CA lifts it, the key is active
  again.
- If the CA **revokes** the certificate, or a hold becomes final, the revocation is published and
  is permanent.

Anyone who looks up the key sees the result: see [Looking up keys](looking-up-keys.md). A
self-signed certificate has no CA, so none of this applies to it.
