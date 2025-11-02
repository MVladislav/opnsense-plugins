"""
    Copyright (c) 2025 MVladislav <dev@mvladislav.online>
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice,
     this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright
     notice, this list of conditions and the following disclaimer in the
     documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
    INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
    AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
    AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
    OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.
"""
import json
import syslog
import time

import requests

from . import BaseAccount


class Hetzner(BaseAccount):
    _services = {"hetznercloud": "api.hetzner.cloud"}

    def __init__(self, account: dict):
        super().__init__(account)

    @staticmethod
    def known_services():
        return {"hetznercloud": "Hetzner Cloud"}

    @staticmethod
    def match(account):
        return account.get("service") in Hetzner._services

    def execute(self):
        """ Hetzner DNS update
        """
        if super().execute():
            ip = self.current_address
            record_type = "AAAA" if ":" in ip else "A"
            zone = self.settings.get("zone")
            ttl = int(self.settings.get("ttl"))

            proto = "https" if self.settings.get("force_ssl", False) else "http"
            base_url = f"{proto}://{self._services[self.settings.get('service')]}/v1"

            self.headers = {
                "User-Agent": "OPNsense-dyndns",
                "Authorization": f"Bearer {self.settings.get('password')}",
            }

            for hostname in self.settings.get("hostnames", "").split(","):
                hostname = hostname.replace(f".{zone}", "")
                url_zone_api = f"zones/{zone}/rrsets/{hostname}/{record_type}"

                # 1. Get existing record info
                status, rrset_resp = self._request("GET", f"{base_url}/{url_zone_api}")
                if not self._response_check(status, rrset_resp):
                    continue
                rrset_rec = rrset_resp.get("rrset") if rrset_resp else None
                if rrset_rec:
                    existing_records = rrset_rec.get("records", [])
                    existing_values = [
                        r.get("value") for r in existing_records if "value" in r
                    ]
                    if ip in existing_values:
                        # Record already up-to-date ({hostname}.{zone}: {ip})
                        continue

                # 2. Create or update record
                if rrset_rec:
                    # Set Records of an RRSet
                    # Found existing {record_type} record id={rrset_rec.get('id')}
                    update_url = f"{base_url}/{url_zone_api}/actions/set_records"
                    update_data = {
                        "records": [{"value": ip, "comment": "Updated by ddclient"}],
                    }
                else:
                    # Create an RRSet
                    # No existing {record_type} record, creating new one.
                    update_url = f"{base_url}/zones/{zone}/rrsets"
                    update_data = {
                        "name": hostname,
                        "type": record_type,
                        "ttl": ttl,
                        "records": [{"value": ip, "comment": "Created by ddclient"}],
                        "labels": {"environment": "prod"},
                    }
                status, update_resp = self._request(
                    "POST", update_url, json=update_data
                )
                if not self._response_check(status, update_resp):
                    continue
                action_id = (
                    update_resp.get("action", {}).get("id") if update_resp else None
                )
                if not action_id:
                    syslog.syslog(
                        syslog.LOG_ERR,
                        f"Account {self.description} failed to update {hostname}.{zone}/{record_type}",
                    )
                    continue

                # 3. Poll action status until success/error
                waiting_time = 5
                for _attempt in range(1, 6):
                    time.sleep(waiting_time)
                    # Checking update status (try {_attempt}/5)
                    status, status_resp = self._request(
                        "GET", f"{base_url}/actions/{action_id}"
                    )
                    if not self._response_check(status, status_resp):
                        continue

                    if not status_resp or "action" not in status_resp:
                        # Invalid action status response
                        time.sleep(waiting_time)
                        continue

                    status = status_resp["action"]["status"]
                    if status == "success":
                        syslog.syslog(
                            syslog.LOG_NOTICE,
                            f"Account {self.description} set new ip {ip} [{json.dumps(status_resp)}]",
                        )
                        break
                    elif status == "error":
                        syslog.syslog(
                            syslog.LOG_ERR,
                            f"Account {self.description} failed to set new ip {ip} [{json.dumps(status_resp.get('error'))}]",
                        )
                        break
            self.update_state(address=ip)
            return True
        return False

    def _request(self, method, url, **kwargs):
        response = requests.request(
            method,
            url,
            headers=self.headers,
            timeout=15,
            **kwargs,
        )
        try:
            data = response.json()
        except Exception:
            syslog.syslog(
                syslog.LOG_ERR,
                f"Account {self.description} requested failed parse body as json [{url}]",
            )
            data = None
        return response.status_code, data

    def _response_check(self, status, data):
        msg = None
        if not status or not data:
            return False
        if status not in [200, 201, 404]:
            msg = f"Account {self.description} failed access api [HTTP {status} :: {data}]"
        elif (data_err := data.get("error")) and "404 Not Found" != data_err.get(
            "message", ""
        ):
            msg = f"Account {self.description} api response error [HTTP {status} :: {data}]"

        if msg is not None:
            syslog.syslog(syslog.LOG_ERR, msg)
            return False
        return True
