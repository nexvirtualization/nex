# Google icons

Nex Controller uses these images to identify Google services. They are Google's trademarks and artwork.
They are not part of Nex branding or covered by Nex's licenses. Their use does not imply that Google endorses Nex.

| File | Used for | Official source | Downloaded | State |
| --- | --- | --- | --- | --- |
| `google-drive.png` (384 × 384) | Google Drive as a backup repository | [Google Drive product logo, 192dp at 2x](https://www.gstatic.com/images/branding/productlogos/drive_2026/v2/web-192dp/logo_drive_2026_color_2x_web_192dp.png) | 2026-12-28 | Unchanged bytes. SHA-256 `c4001930a96e6530f1f2c3dc5d4bd3e40a2d55b4446d885c66b778c56c528ee7` |
| `google-g.png` (240 × 240) | The Sign in with Google button | [Google's sign-in button assets](https://developers.google.com/static/identity/images/signin-assets.zip), member `Android + Web/SVG/Neutral/Theme=Neutral, Show text=No, Shape=Pill, Platform=Android+Web.svg` | 2026-12-28 | The G of that SVG, drawn at 12 times its size on a transparent background without the button's round plate. Shape and colors are unchanged. |

The SVG is not used directly because it draws its colors with `foreignObject`, which some browsers do not show in an
image.

## Rules

From Google's [Drive branding guidelines](https://developers.google.com/workspace/drive/api/guides/branding) and
[sign-in branding guidelines](https://developers.google.com/identity/branding-guidelines):

- The Drive icon may be resized and nothing else: no other colors, crop, shadow, tint, transparency or overlay.
- Always write the full name, "Google Drive".
- The G appears only inside the Sign in with Google button, never alone. Use the current G, never an older one.
- The button keeps Google's colors. Light: `#FFFFFF` with a `#747775` border and `#1F1F1F` text. Dark: `#131314` with a
  `#8E918F` border and `#E3E3E3` text.
- A Drive icon that is itself a button needs a tooltip that names the action.
- Beside a visible name the icon is decoration and has an empty `alt`.

An official public download is not a grant to redistribute. The terms of this artwork still have to be reviewed before an
external release.
