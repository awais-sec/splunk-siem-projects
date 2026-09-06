# SSH Logs Dashboard — Splunk

Classic Dashboard built on `source="ssh_logs.json" host="LinuxServer" sourcetype="_json"`. Time Range input uses a shared token `time_range` (default: All time).

> 💡 **Workflow tip:** keep two tabs open — one in **Search** to build and test a query until it returns the right result, the other in the **Dashboard editor** to paste the working query into a panel.

![Dashboard setup](media/setup.png)

## Panels

**Total SSH Event** — Single Value
```spl
source="ssh_logs.json" host="LinuxServer" sourcetype="_json" | stats count as "Total SSH Event"
```
Counts every SSH event in the log.

**Successful Logins** — Single Value
```spl
source="ssh_logs.json" host="LinuxServer" sourcetype="_json" event_type="Successful SSH Login" | stats count as "Successful Logins"
```
Counts logins that succeeded.

**Failed Login** — Single Value
```spl
source="ssh_logs.json" host="LinuxServer" sourcetype="_json" event_type="Failed SSH Login" | stats count as "Failed Login"
```
Counts failed login attempts.

**Connection Without Authentication** — Single Value
```spl
source="ssh_logs.json" event_type="Connection Without Authentication" | stats count as "Connection Without Authentication"
```
Counts sessions that connected but never completed authentication.

**Failed Logins by username** — Bar Chart
```spl
source="ssh_logs.json" host="LinuxServer" sourcetype="_json" event_type="Failed SSH Login" | top username
```
Ranks which usernames are being targeted most.

**Possible Brute Force & IP Address** — Statistics Table
```spl
source="ssh_logs.json" host="LinuxServer" sourcetype="_json" event_type="Multiple Failed Authentication Attempts" | top id.orig_h
```
Ranks source IPs by repeated failed attempts — the higher the count, the more likely a brute force.

**Brute Force attack with geo-location** — Choropleth Map
```spl
source="ssh_logs.json" host="LinuxServer" sourcetype="_json" event_type="Multiple Failed Authentication Attempts"
| table id.orig_h
| iplocation id.orig_h
| stats count by Country
| geom geo_countries featureIdField="Country"
```
Resolves each attacking IP to a country and plots it on a world map.

![Final dashboard](media/final-dashboard.png)
