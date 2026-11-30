# Media for the guide: how to make them

This folder is not part of the guide. It holds the notes on the screenshots and the recipe for the recording
that the page "Register in five minutes" and the quickstart page show. Redo them whenever a release
changes the sign-up page, the permanence notice or the account page.

No screen or recording may show an email address, a real name or a private path outside the local
`deploy/quickstart/state` folder. Use pseudonyms and test certificates only.

## The screenshots

The screenshots of the pages are not made by hand: `make screenshots` writes them, with a manifest, into
`docs/guide/images/screens/` (see `tools/screenshots/README.md`). The page uses `sign-up-1280.png`,
`permanence-notice-1280.png` and `account-1280.png`, each with an alt text of 20 to 160 characters that
says what the screen shows. The browser's certificate prompt is a window outside the page and cannot be
captured, so the page has a sentence in its place.

## The recording

Three files go in `docs/guide/media/`:

- `quickstart.webm`: the terminal running `scripts/quickstart.sh --yes` as the quickstart page
  shows it, from the command to the printed lookup answer. At most 120 seconds and 3 megabytes
  (VP9, 1280 by 720, no sound). Any screen recorder works, or `asciinema` converted to video.
- `quickstart-poster.png`: a still of the final output, 1280 by 720, at most 150 kilobytes.
- `quickstart.vtt`: captions in WebVTT, one cue per step, in plain words (for example "The script
  asks you to acknowledge that published values are permanent.").

## Landing the media

Add the files, paste the block below where the comments in the pages say, then run
`cargo nextest run -p sigillr-archtest --test guide_register`. Until the files exist, the two media
tests print "media not present" and pass; once any file or block exists, they check everything.

The recording, in `docs/guide/introduction.md` (under the diagram) and in
`docs/guide/quickstart.md` (under "Run it"):

```html
<video controls preload="none" poster="media/quickstart-poster.png" width="960">
  <source src="media/quickstart.webm" type="video/webm">
  <track kind="captions" src="media/quickstart.vtt" srclang="en" label="English" default>
  Your browser cannot play the recording. The commands are on this page.
</video>
```
