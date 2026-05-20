# 2captcha API Reference

## Overview

2captcha is a human-powered CAPTCHA solving service. Supports reCAPTCHA v2/v3, hCaptcha, image CAPTCHAs, and more.

## Pricing

- **reCAPTCHA v2**: ~$2.99 per 1000 solves
- **reCAPTCHA v3**: ~$2.99 per 1000 solves
- **Image CAPTCHA**: ~$0.50-1.00 per 1000 solves
- **hCaptcha**: ~$2.99 per 1000 solves

Current rates: https://2captcha.com/pricing

## Setup

1. Create account: https://2captcha.com/auth/register
2. Get API key: https://2captcha.com/setting
3. Store API key:
   - Environment: `export CAPTCHA_API_KEY=your_key_here`
   - Config file: `~/.config/2captcha/api_key`

## API Endpoints

- Submit: `https://2captcha.com/in.php`
- Get result: `https://2captcha.com/res.php`

## reCAPTCHA v2 Parameters

### Finding reCAPTCHA Parameters

Look for:
- `data-sitekey` attribute in HTML
- `k` parameter in URL like `google.com/recaptcha/api2/anchor?k=SITEKEY`
- Check page source or use browser DevTools

### Invisible reCAPTCHA Detection

Invisible reCAPTCHA if:
- No "I'm not a robot" checkbox visible
- iframe URL contains `size=invisible`
- Challenge appears on form submission

### Submit Request

POST to `https://2captcha.com/in.php`:
```
key=YOUR_API_KEY
method=userrecaptcha
googlekey=SITE_KEY
pageurl=FULL_PAGE_URL
invisible=1  (if invisible)
json=1  (for JSON response)
```

Response: `{"status":1,"request":"CAPTCHA_ID"}`

### Get Result

GET from `https://2captcha.com/res.php?key=API_KEY&action=get&id=CAPTCHA_ID&json=1`

Responses:
- Still solving: `{"status":0,"request":"CAPCHA_NOT_READY"}`
- Solved: `{"status":1,"request":"TOKEN_HERE"}`
- Error: `{"status":0,"request":"ERROR_CODE"}`

### Timing

- Wait 15-20 seconds before first poll
- Poll every 5 seconds
- Typical solve time: 20-40 seconds
- Maximum timeout: 120 seconds

## Using the Solution Token

1. Find `g-recaptcha-response` element (or create it via JS)
2. Set its value to the token: `document.getElementById("g-recaptcha-response").innerHTML = "TOKEN"`
3. Submit the form or call callback function

### Callback Functions

Sometimes there's no submit button, just a callback:
- Find in `data-callback` attribute
- Or in `grecaptcha.render()` function
- Or in `___grecaptcha_cfg.clients[0].aa.l.callback`

Call it: `myCallbackFunction()` or `myCallbackFunction('TOKEN')`

## Error Codes

- `ERROR_WRONG_USER_KEY` - Invalid API key
- `ERROR_KEY_DOES_NOT_EXIST` - API key doesn't exist
- `ERROR_ZERO_BALANCE` - No balance
- `ERROR_NO_SLOT_AVAILABLE` - All workers busy (retry in 5s)
- `ERROR_WRONG_GOOGLEKEY` - Invalid site key
- `ERROR_GOOGLEKEY` - Missing site key
- `ERROR_PAGEURL` - Missing page URL

## Reporting Results

Help improve accuracy by reporting results:

Good: `https://2captcha.com/res.php?key=API_KEY&action=reportgood&id=CAPTCHA_ID`
Bad: `https://2captcha.com/res.php?key=API_KEY&action=reportbad&id=CAPTCHA_ID`

## Alternative Services

If 2captcha is down or expensive:
- **CapSolver**: https://capsolver.com (similar pricing)
- **Anti-Captcha**: https://anti-captcha.com (slightly cheaper)
- **Death By Captcha**: https://www.deathbycaptcha.com

All use similar APIs.
