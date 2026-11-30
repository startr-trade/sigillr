# Media for the guide: how to make them

This folder is not part of the guide. It holds the recipe for the screenshots and the recording
that the page "Register in five minutes" and the quickstart page show. Redo them whenever a release
changes the sign-up page, the permanence notice or the account page.

No screen may show an email address, a real name or a private path outside the local
`deploy/quickstart/state` folder. Use pseudonyms and test certificates only.

## The four screenshots

Four PNG files go in `docs/guide/images/register/`, named:

- `01-certificate-prompt.png`
- `02-sign-up.png`
- `03-permanence-notice.png`
- `04-account.png`

Each is 1280 pixels wide (browser window 1280 by 800, light theme, 100 percent zoom, cropped to the
page content, up to 800 pixels high) and at most 200 kilobytes. Run `oxipng` or the browser's own
export; if a file is still larger, reduce its colours.

1. Run `scripts/quickstart.sh --yes --user-id qs-shots`. Keep the default port 8443, because the
   registry records the origin. This starts a local instance and registers its own certificate.
2. Make a second certificate for the screenshots, in a scratch folder, with the three commands of
   step 1 of "Register in five minutes" (subject `/CN=my test certificate`).
3. Start Firefox with a new empty profile (`firefox -no-remote -profile <scratch folder>`). Import
   `client.p12`, and `deploy/quickstart/state/tls/public.crt` under Authorities, as in step 2 of the
   page. Set the window to 1280 by 800.
4. Open `https://login.sigillr.localhost:8443/signup` (the host name resolves to your machine through
   `*.localhost`). Take screenshot 01 of the certificate prompt: it is an operating-system dialog, so
   use the system's own screenshot tool. Choose the certificate and take 02 (the sign-up page). Take
   03 (the permanence notice, scrolled into view). Register with the user_id `shot-seal`, open `/me`
   and take 04.
5. Run `scripts/quickstart.sh --down` and delete the scratch profile.

The page uses each file with an alt text of 20 to 160 characters that says what the screen shows.

## The recording

Three files go in `docs/guide/media/`:

- `quickstart.webm`: the terminal running `scripts/quickstart.sh --yes` as the quickstart page
  shows it, from the command to the printed lookup answer. At most 120 seconds and 3 megabytes
  (VP9, 1280 by 720, no sound). Any screen recorder works, or `asciinema` converted to video.
- `quickstart-poster.png`: a still of the final output, 1280 by 720, at most 150 kilobytes.
- `quickstart.vtt`: captions in WebVTT, one cue per step, in plain words (for example "The script
  asks you to acknowledge that published values are permanent.").

## Landing the media

Add the files, paste the blocks below where the comments in the pages say, then run
`cargo nextest run -p sigillr-archtest --test guide_register`. Until the files exist, the two media
tests print "media not present" and pass; once any file or block exists, they check everything.

Screenshots, in `docs/guide/register-in-five-minutes.md` (01 and 02 after step 3's first
paragraph, 03 where its comment is, 04 under step 4):

```markdown
![The browser asking which certificate to present to the login host](images/register/01-certificate-prompt.png)

![The sign-up page showing the fingerprint of your key and a box to choose a user_id](images/register/02-sign-up.png)

![The permanence notice with the box you tick before anything is published](images/register/03-permanence-notice.png)

![The account page listing your user_id and your key with its status](images/register/04-account.png)
```

The recording, in `docs/guide/introduction.md` (under the diagram) and in
`docs/guide/quickstart.md` (under "Run it"):

```html
<video controls preload="none" poster="media/quickstart-poster.png" width="960">
  <source src="media/quickstart.webm" type="video/webm">
  <track kind="captions" src="media/quickstart.vtt" srclang="en" label="English" default>
  Your browser cannot play the recording. The commands are on this page.
</video>
```
