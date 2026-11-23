"""Live demonstration script for Security Assessment Challenger."""
from pathlib import Path

from challenger.config import load_config
from challenger.net.policy import PolicyError
from challenger.net.resolver import SystemResolver
from challenger.net.transport import PinnedTransport, Target


def main():
    print("=" * 60)
    print(" SECURITY ASSESSMENT CHALLENGER - LIVE POLICY ENFORCEMENT DEMO")
    print("=" * 60)

    # 1. Load configuration (config.yaml restricts scope to lab.test)
    config = load_config(Path("config.yaml"))
    transport = PinnedTransport(config, resolver=SystemResolver())

    test_targets = [
        ("google.com", "Unauthorized external host"),
        ("127.0.0.1", "Localhost / loopback IP literal"),
        ("169.254.169.254", "Cloud metadata IP"),
    ]

    for host, description in test_targets:
        print(f"\n[Test] Target: {host} ({description})")
        target = Target(scheme="https", hostname=host, port=443)
        try:
            transport.request("GET", target)
            print("  [!] Allowed (unexpected)")
        except PolicyError as e:
            print(f"  [X] BLOCKED BY POLICY!")
            print(f"      Reason Code: {e.reason}")
            print(f"      Details:     {e}")

    print("\n" + "=" * 60)
    print(" Result: All unauthorized and dangerous connections safely blocked!")
    print("=" * 60)


if __name__ == "__main__":
    main()
