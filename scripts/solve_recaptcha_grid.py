#!/usr/bin/env python3
"""
Solve reCAPTCHA v2 image grid challenges using 2captcha API.
"""

import os
import sys
import time
import requests
import argparse
import base64
from pathlib import Path


class GridCaptchaSolver:
    def __init__(self, api_key):
        self.api_key = api_key
        self.submit_url = "https://2captcha.com/in.php"
        self.result_url = "https://2captcha.com/res.php"
    
    def solve_grid(self, image_path, instruction, rows=3, cols=3, timeout=120):
        """
        Solve reCAPTCHA grid challenge.
        
        Args:
            image_path: Path to screenshot of the grid
            instruction: Text instruction (e.g., "select images with boats")
            rows: Number of rows in grid (default 3)
            cols: Number of columns in grid (default 3)
            timeout: Maximum time to wait for solution
        
        Returns:
            List of cell numbers to click (1-indexed)
        """
        print(f"Submitting reCAPTCHA grid to 2captcha...", file=sys.stderr)
        
        # Read and encode image
        with open(image_path, 'rb') as f:
            image_data = base64.b64encode(f.read()).decode('utf-8')
        
        # Submit request
        data = {
            'key': self.api_key,
            'method': 'base64',
            'recaptcha': 1,
            'body': image_data,
            'textinstructions': instruction,
            'recaptcharows': rows,
            'recaptchacols': cols,
            'json': 1
        }
        
        response = requests.post(self.submit_url, data=data)
        result = response.json()
        
        if result.get("status") != 1:
            raise Exception(f"Failed to submit CAPTCHA: {result.get('request', 'Unknown error')}")
        
        captcha_id = result["request"]
        print(f"CAPTCHA ID: {captcha_id}", file=sys.stderr)
        
        # Poll for result
        print("Waiting for solution (this typically takes 30-60 seconds for grid)...", file=sys.stderr)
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
                
                # Parse solution: "click:3/7/9" or "No_matching_images"
                if solution == "No_matching_images":
                    return []
                
                if solution.startswith("click:"):
                    cells = solution.replace("click:", "").split("/")
                    return [int(cell) for cell in cells]
                
                raise Exception(f"Unexpected solution format: {solution}")
                
            elif result.get("request") == "CAPCHA_NOT_READY":
                continue
            else:
                raise Exception(f"Error getting result: {result.get('request', 'Unknown error')}")
        
        raise Exception(f"Timeout after {timeout}s")


def get_api_key():
    """Get API key from environment or config file"""
    api_key = os.getenv("CAPTCHA_API_KEY") or os.getenv("TWOCAPTCHA_API_KEY")
    
    if not api_key:
        config_path = Path.home() / ".config" / "2captcha" / "api_key"
        if config_path.exists():
            api_key = config_path.read_text().strip()
    
    return api_key


def main():
    parser = argparse.ArgumentParser(description="Solve reCAPTCHA grid challenges using 2captcha API")
    parser.add_argument("--api-key", help="2captcha API key (or set CAPTCHA_API_KEY env var)")
    parser.add_argument("--image", required=True, help="Path to screenshot of the grid")
    parser.add_argument("--instruction", required=True, help="Instruction text (e.g., 'select images with boats')")
    parser.add_argument("--rows", type=int, default=3, help="Number of rows (default: 3)")
    parser.add_argument("--cols", type=int, default=3, help="Number of columns (default: 3)")
    parser.add_argument("--timeout", type=int, default=120, help="Timeout in seconds")
    
    args = parser.parse_args()
    
    # Get API key
    api_key = args.api_key or get_api_key()
    
    if not api_key:
        print("Error: No API key provided. Set CAPTCHA_API_KEY environment variable or use --api-key", file=sys.stderr)
        sys.exit(1)
    
    solver = GridCaptchaSolver(api_key)
    
    try:
        cells = solver.solve_grid(
            image_path=args.image,
            instruction=args.instruction,
            rows=args.rows,
            cols=args.cols,
            timeout=args.timeout
        )
        
        if not cells:
            print("No_matching_images")
        else:
            # Output as comma-separated list
            print(",".join(str(cell) for cell in cells))
    
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
