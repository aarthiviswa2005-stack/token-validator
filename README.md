# Token Validator

A Python tool that scans files or folders for exposed API keys and tokens,
then classifies each one as LIKELY REAL, UNCERTAIN or LIKELY PLACEHOLDER.

## How it works
- Pattern matching (regex) recognises key formats such as AWS, GitHub, Google, SendGrid, Slack and Stripe
- Entropy analysis checks how random a string looks; real keys are random, fake ones are not
- Context checks look for words like "example" or "your_key"
- Secrets are masked in the output

## Usage
python token_validator.py <file_or_folder>

## What I added
I extended the tool with detection for SendGrid API keys.

## Note
Scan only code you own or have permission to test. Results are heuristic, so verify manually.
