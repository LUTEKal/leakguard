# Artwork sources

`banner.html`, `social.html` and `icon.html` produce the images in `.github/assets/` and `.claude-plugin/icon.png`.
Plain HTML and CSS, no generated art: the terminal text is real leakguard output (masked key), the mark is drawn by `mark.js`.

Render with headless Chrome from this folder (fonts load from Google Fonts):

```
chrome --headless=new --hide-scrollbars --force-device-scale-factor=1 --virtual-time-budget=8000 --window-size=1280,640 --screenshot=banner.png banner.html
chrome --headless=new --hide-scrollbars --force-device-scale-factor=1 --virtual-time-budget=8000 --window-size=1280,640 --screenshot=social-preview.png social.html
chrome --headless=new --hide-scrollbars --force-device-scale-factor=1 --virtual-time-budget=8000 --window-size=512,512 --screenshot=icon.png icon.html
```
