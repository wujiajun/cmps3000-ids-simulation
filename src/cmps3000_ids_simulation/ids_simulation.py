from dataclasses import dataclass

SUSPICIOUS_SCORE = 2  # points for a suspicious event
BLOCK_SCORE = 5  # points for a block-worthy event

FAILED_LOGIN_LIMIT = 8  # number of failed logins that triggers a brute force alert
TRAFFIC_MULTIPLIER = 10  # multiplier for unusual traffic (e.g., 10x the usual amount)
PORT_LIMIT = 10  # number of different ports touched that triggers a port scan alert


# ABSTRACTION: an event keeps only the fields we need to decide.
# We ignore usernames, passwords, message content, browser, etc.


@dataclass
class Event:
    ip: str  # IP address of the user
    failed_logins: int  # number of failed login attempts
    mb_sent_out: int  # number of megabytes sent out
    usual_mb: int  # usual number of megabytes sent out
    ports_touched: int  # number of different ports touched
    hour: int  # hour of the day (0-23) when the event occurred


# DECOMPOSITION: prepare the fake input data.


def load_events() -> list[Event]:
    return [
        Event("192.168.1.10", 0, 20, 25, 1, 14),  # normal user
        Event("192.168.1.11", 1, 30, 25, 2, 9),  # normal, one typo in password
        Event("10.0.0.5", 8, 5, 5, 1, 15),  # exactly 8 failed logins
        Event("203.0.113.7", 0, 600, 20, 1, 13),  # 600 MB when 20 MB is usual
        Event("198.51.100.20", 0, 10, 10, 25, 11),  # touching many ports
        Event("203.0.113.99", 9, 450, 15, 3, 3),  # several signs at the same time
        Event(
            "192.168.1.12", 7, 30, 25, 2, 2
        ),  # edge case: 7 failures, just under the limit
        Event(
            "192.168.1.13", 0, 300, 20, 1, 2
        ),  # night backup job (real, but looks bad)
    ]


# PATTERN RECOGNITION: each rule looks for one known attack pattern.
# A rule returns the points it adds (0 means the rule did not match).


def rule_brute_force(event) -> int:
    if event.failed_logins >= FAILED_LOGIN_LIMIT:
        return 3
    return 0


def rule_unusual_traffic(event) -> int:
    if event.mb_sent_out > event.usual_mb * TRAFFIC_MULTIPLIER:
        return 3
    return 0


def rule_port_scan(event) -> int:
    if event.ports_touched > PORT_LIMIT:
        return 2
    return 0


def rule_odd_hour(event) -> int:
    if event.hour >= 0 and event.hour <= 5:
        return 1
    return 0


RULES = [
    {"Brute force": rule_brute_force},
    {"Unusual traffic": rule_unusual_traffic},
    {"Port scan": rule_port_scan},
    {"Odd hour": rule_odd_hour},
]


def check_rules(event) -> tuple[int, list[str]]:
    score = 0
    matched_rules = []
    for rule in RULES:
        for name, func in rule.items():
            points = func(event)
            if points > 0:
                score += points
                matched_rules.append(name)
                print(
                    f"Rule '{name}' matched for IP {event.ip}, adding {points} points."
                )
    return score, matched_rules


# ALGORITHMIC THINKING: clear steps -> input, conditions, rules, decision.


def decide_action(score: int) -> str:
    if score >= BLOCK_SCORE:
        return "BLOCK"
    elif score >= SUSPICIOUS_SCORE:
        return "SUSPICIOUS"
    else:
        return "NORMAL"


def main() -> None:
    print("Hello from cmps3000-ids-simulation!")
    counts = {"NORMAL": 0, "SUSPICIOUS": 0, "BLOCK": 0}
    events = load_events()
    for event in events:
        score, matched_rules = check_rules(event)
        action = decide_action(score)
        counts[action] += 1
        print(
            f"Event from IP {event.ip} scored {score} points ({', '.join(matched_rules)}), action: {action}"
        )
    print(
        f"Summary: {counts['NORMAL']} normal, {counts['SUSPICIOUS']} suspicious, {counts['BLOCK']} blocked."
    )


if __name__ == "__main__":
    main()
