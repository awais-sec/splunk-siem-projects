# Apache Logs Dashboard — Splunk

Classic Dashboard built on `source="apache_logs.json" host="webserver" sourcetype="_json"`. Time Range input uses a shared token `time_range` (default: All time).

> 💡 **Workflow tip:** keep two tabs open — one in **Search** to build and test a query until it returns the right result, the other in the **Dashboard editor** to paste the working query into a panel.

![Dashboard setup](media/setup.png)

## Panels

**Total Web Requests** — Single Value

```spl
source="apache_logs.json" host="webserver" sourcetype="_json" | stats count AS "Total Web Requests"
```

Counts every request the web server received.

**Successful Response** — Single Value

```spl
source="apache_logs.json" host="webserver" sourcetype="_json" method=GET status=200 | stats count AS "Successful Responses"
```

Counts GET requests that returned 200 OK.

**Client Errors** — Single Value

```spl
source="apache_logs.json" host="webserver" sourcetype="_json" | where status>=400 and status<500 | stats count AS "Client Errors"
```

Counts 4xx responses (bad request, not found, forbidden, etc.).

**Server Errors** — Single Value

```spl
source="apache_logs.json" host="webserver" sourcetype="_json" | where status>=500 | stats count AS "Server Errors"
```

Counts 5xx responses (server-side failures).

**Top Requested URIs** — Bar Chart

```spl
source="apache_logs.json" host="webserver" sourcetype="_json" | stats count as "Hits" by uri
```

Ranks which URIs are hit most often.

**Top Client IP Addresses** — Bar Chart

```spl
source="apache_logs.json" host="webserver" sourcetype="_json" | stats count AS "IP" by ip
```

Ranks client IPs by request volume.

**Web Traffic by Client IP Addresses** — Choropleth Map

```spl
source="apache_logs.json" host="webserver" sourcetype="_json" method=GET
| table ip
| iplocation ip
| stats count by Country
| geom geo_countries featureIdField="Country"
```

Resolves client IPs to country and plots request volume on a world map.

![Final dashboard](media/final-dashboard.png)
