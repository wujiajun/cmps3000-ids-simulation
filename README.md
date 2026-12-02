# CMPS-3000 Project 2 - Mini IDS Simulation
 
A small Python program that acts like a simple **Intrusion Detection System (IDS)**.
It reads fake network events, checks them against a few rules, and decides if each
event is **NORMAL**, **SUSPICIOUS** or **BLOCKED**.
 
This is Part C (CT System Modelling) of our Project 2 for
Computational Thinking and Problem Solving (CMPS-3000-BSA), Group 3.
 
## How it works
 
For each event, the program follows these steps:
 
1. **Input**: load the fake events.
2. **Rules**: check each event against four rules. Each rule adds points if it matches.
3. **Decision**: use the total score to decide what to do.
| Rule | What it looks for | Points |
|---|---|---|
| Brute force | 8 or more failed logins | 3 |
| Unusual traffic | Data sent out is more than 10 times the usual amount | 3 |
| Port scan | More than 10 different ports used | 2 |
| Odd hour | Activity between 00:00 and 05:59 | 1 |
 
| Total score | Decision |
|---|---|
| 0 - 1 | NORMAL |
| 2 - 4 | SUSPICIOUS (allow, but send an alert) |
| 5 or more | BLOCKED |
 
The brute force rule is based on Wazuh rule 5712 (many failed logins in a short time).
The unusual traffic rule is based on Amazon GuardDuty (much more data than usual).
Both are case studies in Part B of our report.
 
## Computational thinking in the code
 
- **Decomposition**: the program is split into small functions (`load_events`, `check_rules`, `decide_action`, `main`).
- **Pattern recognition**: each rule looks for one known attack pattern.
- **Abstraction**: the `Event` class keeps only six fields. It ignores usernames, passwords and message content.
- **Algorithmic thinking**: the program follows clear steps: input, rules, score, decision.
## Test data
 
The program has 8 fake events. Two of them show the limits of a simple IDS:
 
- `192.168.1.12` has 7 failed logins. This is just under the limit, so the attack is **not** detected (false negative).
- `192.168.1.13` is a normal night backup job. It sends a lot of data at night, so it is marked SUSPICIOUS (false positive).
Expected result: 3 NORMAL, 4 SUSPICIOUS, 1 BLOCKED.
 
## Requirements
 
- Python 3.12 or newer
- [uv](https://docs.astral.sh/uv/)
- No other packages are needed. The program uses only the Python standard library.
## How to run
 
```bash
git clone https://github.com/wujiajun/cmps3000-ids-simulation.git
cd cmps3000-ids-simulation
uv run cmps3000-ids-simulation
```
 
## Project structure
 
```
src/cmps3000_ids_simulation/
    __init__.py          # makes the program runnable from the command line
    ids_simulation.py    # events, rules, decision and main program
pyproject.toml
README.md
```
 
## AI disclosure
 
Claude (an AI assistant) was used to provide
a starting skeleton with the test events, and to help organize the wording of some
code comments and this README. Jason wrote the rule functions, built and ran the
project, and checked the results.
 
## Team
 
Group 3: Jaylene Hughes, Noah Stanich, Ian Tremblay, Jiao Wang, Jason Wu.
 