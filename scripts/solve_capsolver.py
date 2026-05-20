#!/usr/bin/env python3
"""
Solve reCAPTCHA using CapSolver API (better grid recognition).
"""

import os
import sys
import time
import requests
import argparse
import base64
from pathlib import Path


class CapSolver:
    def __init__(self, api_key):
        self.api_key = api_key
        self.api_url = "https://api.capsolver.com/createTask"
        self.result_url = "https://api.capsolver.com/getTaskResult"
    
    def solve_recaptcha_v2(self, sitekey, pageurl, invisible=False, timeout=120):
        """Solve reCAPTCHA v2 token-based"""
        task_data = {
            "clientKey": self.api_key,
            "task": {
                "type": "ReCaptchaV2TaskProxyLess",
                "websiteURL": pageurl,
                "websiteKey": sitekey
            }
        }
        
        if invisible:
            task_data["task"]["isInvisible"] = True
        
        print("Submitting reCAPTCHA v2 to CapSolver...", file=sys.stderr)
        response = requests.post(self.api_url, json=task_data)
        result = response.json()
        
        if result.get("errorId") != 0:
            raise Exception(f"Failed to submit: {result.get('errorDescription')}")
        
        task_id = result["taskId"]
        print(f"Task ID: {task_id}", file=sys.stderr)
        
        # Poll for result
        print("Waiting for solution (typically 20-40s)...", file=sys.stderr)
        start_time = time.time()
        
        while time.time() - start_time < timeout:
            time.sleep(3)
            
            check_data = {
                "clientKey": self.api_key,
                "taskId": task_id
            }
            
            response = requests.post(self.result_url, json=check_data)
            result = response.json()
            
            if result.get("status") == "ready":
                token = result["solution"]["gRecaptchaResponse"]
                elapsed = int(time.time() - start_time)
                print(f"✓ Solved in {elapsed}s", file=sys.stderr)
                return token
            elif result.get("status") == "processing":
                continue
            else:
                raise Exception(f"Error: {result.get('errorDescription', 'Unknown error')}")
        
        raise Exception(f"Timeout after {timeout}s")
    
    def solve_recaptcha_grid(self, image_path, question, timeout=120):
        """
        Solve reCAPTCHA grid image recognition.
        
        Args:
            image_path: Path to screenshot
            question: Question ID (e.g., "/m/015kr" for bridges)
            timeout: Max wait time
        
        Returns:
            List of cell numbers to click (1-indexed, left-to-right, top-to-bottom)
        """
        print("Submitting reCAPTCHA grid to CapSolver...", file=sys.stderr)
        
        with open(image_path, 'rb') as f:
            image_data = base64.b64encode(f.read()).decode('utf-8')
        
        task_data = {
            "clientKey": self.api_key,
            "task": {
                "type": "ReCaptchaV2Classification",
                "image": image_data,
                "question": question
            }
        }
        
        response = requests.post(self.api_url, json=task_data)
        result = response.json()
        
        if result.get("errorId") != 0:
            raise Exception(f"Failed: {result.get('errorDescription')}")
        
        # CapSolver returns result immediately for image recognition
        if result.get("status") == "ready":
            # Result format: array of booleans indicating which cells to click
            solution = result["solution"]
            cells = [i+1 for i, val in enumerate(solution.get("objects", [])) if val]
            
            if not cells:
                print("No matching images found", file=sys.stderr)
                return []
            
            print(f"✓ Solution: cells {cells}", file=sys.stderr)
            return cells
        else:
            raise Exception(f"Unexpected response: {result}")


# Question ID mappings for reCAPTCHA
QUESTIONS = {
    "taxis": "/m/0pg52",
    "bus": "/m/01bjv",
    "school bus": "/m/02yvhj",
    "motorcycles": "/m/04_sv",
    "tractors": "/m/013xlm",
    "chimneys": "/m/01jk_4",
    "crosswalks": "/m/014xcs",
    "traffic lights": "/m/015qff",
    "bicycles": "/m/0199g",
    "parking meters": "/m/015qbp",
    "cars": "/m/0k4j",
    "bridges": "/m/015kr",
    "boats": "/m/019jd",
    "palm trees": "/m/0cdl1",
    "mountains or hills": "/m/09d_r",
    "fire hydrant": "/m/01pns0",
    "stairs": "/m/01lynh"
}


def get_api_key():
    """Get API key from environment or config file"""
    api_key = os.getenv("CAPSOLVER_API_KEY")
    
    if not api_key:
        config_path = Path.home() / ".config" / "capsolver" / "api_key"
        if config_path.exists():
            api_key = config_path.read_text().strip()
    
    return api_key


def main():
    parser = argparse.ArgumentParser(description="Solve CAPTCHAs using CapSolver API")
    parser.add_argument("--api-key", help="CapSolver API key")
    parser.add_argument("--sitekey", help="reCAPTCHA site key")
    parser.add_argument("--pageurl", help="Full URL of the page with reCAPTCHA")
    parser.add_argument("--invisible", action="store_true", help="Invisible reCAPTCHA")
    parser.add_argument("--image", help="Path to grid image")
    parser.add_argument("--question", help="Question text (e.g., 'traffic lights' or '/m/015qff')")
    parser.add_argument("--timeout", type=int, default=120, help="Timeout in seconds")
    
    args = parser.parse_args()
    
    api_key = args.api_key or get_api_key()
    
    if not api_key:
        print("Error: No API key. Set CAPSOLVER_API_KEY or use --api-key", file=sys.stderr)
        print("Get key from: https://dashboard.capsolver.com/dashboard/overview", file=sys.stderr)
        sys.exit(1)
    
    solver = CapSolver(api_key)
    
    try:
        if args.image and args.question:
            # Solve grid
            question = args.question.lower()
            if question in QUESTIONS:
                question_id = QUESTIONS[question]
            elif question.startswith("/m/"):
                question_id = question
            else:
                print(f"Error: Unknown question '{args.question}'", file=sys.stderr)
                print(f"Supported: {', '.join(QUESTIONS.keys())}", file=sys.stderr)
                sys.exit(1)
            
            cells = solver.solve_recaptcha_grid(args.image, question_id, timeout=args.timeout)
            if cells:
                print(",".join(str(cell) for cell in cells))
            else:
                print("No_matching_images")
        
        elif args.sitekey and args.pageurl:
            # Solve token-based
            token = solver.solve_recaptcha_v2(
                sitekey=args.sitekey,
                pageurl=args.pageurl,
                invisible=args.invisible,
                timeout=args.timeout
            )
            print(token)
        
        else:
            print("Error: Provide either (--image + --question) or (--sitekey + --pageurl)", file=sys.stderr)
            sys.exit(1)
    
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
