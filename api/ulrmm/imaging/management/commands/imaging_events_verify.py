# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from django.core.management.base import BaseCommand, CommandError


def _shown(values):
    more = f" and {len(values) - 20} more" if len(values) > 20 else ""
    return ", ".join(str(v) for v in values[:20]) + more


class Command(BaseCommand):
    help = (
        "Check the hash chain of the imaging audit events against the audit "
        "log and print its head; exits 1 on a break, an audit row without its "
        "event or an event whose audit row is gone"
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--anchor",
            help="Previously exported sequence:sha256 held outside this database",
        )

    def handle(self, *args, **options):
        from imaging.service import chain_report

        report = chain_report()
        findings = []
        if options.get("anchor"):
            from imaging.models import ImagingEvent

            n, _, expected = options["anchor"].partition(":")
            if not (
                n.isascii()
                and n.isdigit()
                and 1 <= len(n) <= 18
                and ImagingEvent.objects.filter(seq=int(n), hash=expected).exists()
            ):
                raise CommandError(
                    "The independently retained imaging audit head is missing or different."
                )
        if report["breaks"]:
            findings.append(
                f"Imaging event chain broken at {len(report['breaks'])} row(s): "
                f"{_shown(report['breaks'])}"
            )
        if report["unchained"]:
            findings.append(
                f"{len(report['unchained'])} imaging audit row(s) without a chain "
                f"event, audit ids: {_shown(report['unchained'])}"
            )
        if report["gone"]:
            findings.append(
                f"{len(report['gone'])} chain event(s) whose audit row is gone, "
                f"seq: {_shown(report['gone'])}"
            )
        seq, digest = report["head"]
        # an admin keeps this line elsewhere: a chain rebuilt from scratch
        # cannot end in the same head
        self.stdout.write(f"Imaging event chain head: seq {seq}, sha256 {digest}")
        if findings:
            raise CommandError("; ".join(findings))
        self.stdout.write(f"Imaging event chain intact: {report['events']} events.")
