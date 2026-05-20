#!/usr/bin/env python3
"""
Solve reCAPTCHA v2 using 2captcha API.
Returns the solution token to stdout.
"""

import os
import sys
import time
import requests
import argparse
from pathlib import Path


class CaptchaSolver:
    def __init__(self, api_key):
        self.api_key = api_key
        self.submit_url = "https://2captcha.com/in.php"
        self.result_url = "https://2captcha.com/res.php"
    
    def solve_recaptcha_v2(self, sitekey, pageurl, invisible=False, timeout=120):
        """
        Solve reCAPTCHA v2 challenge.
        
        Args:
            sitekey: The site key (data-sitekey or k parameter)
            pageurl: Full URL of the page with reCAPTCHA
            invisible: Whether this is invisible reCAPTCHA (default: False)
            timeout: Maximum time to wait for solution (default: 120s)
        
        Returns:
            The solution token string
        """
        # Submit the CAPTCHA
        params = {
            "key": self.api_key,
            "method": "userrecaptcha",
            "googlekey": sitekey,
            "pageurl": pageurl,
            "json": 1
        }
        
        if invisible:
            params["invisible"] = 1
        
        print(f"Submitting reCAPTCHA v2 to 2captcha...", file=sys.stderr)
        response = requests.post(self.submit_url, data=params)
        result = response.json()
        
        if result.get("status") != 1:
            raise Exception(f"Failed to submit CAPTCHA: {result.get('request', 'Unknown error')}")
        
        captcha_id = result["request"]
        print(f"CAPTCHA ID: {captcha_id}", file=sys.stderr)
        
        # Poll for result
        print("Waiting for solution (this typically takes 20-40 seconds)...", file=sys.stderr)
        start_time = time.time()
        
        while time.time() - start_time < timeout:
            time.sleep(5)
            
            params = {
                "key": self.api_key,
                "action": "get",
                "id": captcha_id,
                "json": 1
            }
            
            response = requests.get(self.result_url, params=params)
            result = response.json()
            
            if result.get("status") == 1:
                token = result["request"]
                elapsed = int(time.time() - start_time)
                print(f"✓ Solved in {elapsed}s", file=sys.stderr)
                return token
            elif result.get("request") == "CAPCHA_NOT_READY":
                continue
            else:
                raise Exception(f"Error getting result: {result.get('request', 'Unknown error')}")
        
        raise Exception(f"Timeout after {timeout}s")
    
    def solve_image_captcha(self, image_path, timeout=120):
        """
        Solve image CAPTCHA (grid selection, etc.)
        
        Args:
            image_path: Path to the CAPTCHA image
            timeout: Maximum time to wait for solution
        
        Returns:
            The solution text or coordinates
        """
        print(f"Submitting image CAPTCHA to 2captcha...", file=sys.stderr)
        
        with open(image_path, 'rb') as f:
            files = {'file': f}
            data = {
                'key': self.api_key,
                'method': 'post',
                'json': 1
            }
            
            response = requests.post(self.submit_url, files=files, data=data)
            result = response.json()
        
        if result.get("status") != 1:
            raise Exception(f"Failed to submit CAPTCHA: {result.get('request', 'Unknown error')}")
        
        captcha_id = result["request"]
        print(f"CAPTCHA ID: {captcha_id}", file=sys.stderr)
        
        # Poll for result
        print("Waiting for solution...", file=sys.stderr)
        start_time = time.time()
        
        while time.time() - start_time < timeout:
            time.sleep(5)
            
            params = {
                "key": self.api_key,
                "action": "get",
                "id": captcha_id,
                "json": 1
            }
            
            response = requests.get(self.result_url, params=params)
            result = response.json()
            
            if result.get("status") == 1:
                solution = result["request"]
                elapsed = int(time.time() - start_time)
                print(f"✓ Solved in {elapsed}s", file=sys.stderr)
                return solution
            elif result.get("request") == "CAPCHA_NOT_READY":
                continue
            else:
                raise Exception(f"Error getting result: {result.get('request', 'Unknown error')}")
        
        raise Exception(f"Timeout after {timeout}s")
    
    def report_good(self, captcha_id):
        """Report that a CAPTCHA solution was accepted"""
        params = {
            "key": self.api_key,
            "action": "reportgood",
            "id": captcha_id
        }
        requests.get(self.result_url, params=params)
    
    def report_bad(self, captcha_id):
        """Report that a CAPTCHA solution was rejected"""
        params = {
            "key": self.api_key,
            "action": "reportbad",
            "id": captcha_id
        }
        requests.get(self.result_url, params=params)


def get_api_key():
    """Get API key from environment or config file"""
    # Try environment variable first
    api_key = os.getenv("CAPTCHA_API_KEY") or os.getenv("TWOCAPTCHA_API_KEY")
    
    if not api_key:
        # Try config file
        config_path = Path.home() / ".config" / "2captcha" / "api_key"
        if config_path.exists():
            api_key = config_path.read_text().strip()
    
    return api_key


def main():
    parser = argparse.ArgumentParser(description="Solve CAPTCHAs using 2captcha API")
    parser.add_argument("--api-key", help="2captcha API key (or set CAPTCHA_API_KEY env var)")
    parser.add_argument("--sitekey", help="reCAPTCHA site key")
    parser.add_argument("--pageurl", help="Full URL of the page with reCAPTCHA")
    parser.add_argument("--invisible", action="store_true", help="Invisible reCAPTCHA")
    parser.add_argument("--image", help="Path to image CAPTCHA file")
    parser.add_argument("--timeout", type=int, default=120, help="Timeout in seconds")
    
    args = parser.parse_args()
    
    # Get API key
    api_key = args.api_key or get_api_key()
    
    if not api_key:
        print("Error: No API key provided. Set CAPTCHA_API_KEY environment variable or use --api-key", file=sys.stderr)
        print("Get your API key from: https://2captcha.com/setting", file=sys.stderr)
        sys.exit(1)
    
    solver = CaptchaSolver(api_key)
    
    try:
        if args.image:
            # Solve image CAPTCHA
            solution = solver.solve_image_captcha(args.image, timeout=args.timeout)
            print(solution)
        elif args.sitekey and args.pageurl:
            # Solve reCAPTCHA v2
            token = solver.solve_recaptcha_v2(
                sitekey=args.sitekey,
                pageurl=args.pageurl,
                invisible=args.invisible,
                timeout=args.timeout
            )
            print(token)
        else:
            print("Error: Either provide --sitekey and --pageurl for reCAPTCHA, or --image for image CAPTCHA", file=sys.stderr)
            sys.exit(1)
    
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
