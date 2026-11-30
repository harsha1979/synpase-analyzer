# Integration Overview (human-readable)

_Generated from `/Users/wso2/x/sample-project` by synapse_analyzer.py. Numbered steps describe what happens to a message; technical details are in the full report._

## Project: OrderFulfilmentProject

**In short:** this project exposes 2 REST APIs (4 operations), 1 SOAP/HTTP proxy, 1 listener, 1 scheduled job, 1 queue consumer, built from 13 sequences, 2 templates and 6 custom Java mediators.

### At a glance

| Operation | Trigger | What it does |
|---|---|---|
| Customer — `GET /customers/{id}/profile` | REST API | Auth; In parallel; Waits for all responses |
| Order — `POST /orders` | REST API | Auth; Validate order; Enrich customer; Inventory check; Checks whether `INVENTORY_OK = 'true'` |
| Order — `GET /orders/{orderId}` | REST API | Auth; Returns a cached response if one exists; Calls GET `http://orders-db-svc:8080/orders/{uri.var.orderId}`; Depending on request field `status`; Caches the response for later requests; Responds to the client |
| Order — `PUT /orders/{orderId}/cancel` | REST API | Auth; Fraud check; Retry call; Responds to the client |
| Legacy invoice | SOAP/HTTP service (http https) | Validates the request against schema `InvoiceSchema`; Transforms the message with XSLT `InvoiceTransform`; Forwards the request to Invoice soap service; When the backend responds |
| Order file | FILE listener on `file:///data/orders/in`, every 10s | Picks up `text/csv` files; Transforms the data with mapping `CsvToOrder`; For each item in request field `orders`; Email connector; Ends processing |
| Stale order cleanup | Scheduled daily at 02:00 | Reads from database `jdbc/OrdersDB`; If `STALE_COUNT > 0` (set by database lookup); Ends processing |
| Notification forwarder | Queue consumer on `NotificationStore`, every 2s | Takes each message from `NotificationStore` and delivers it to Notifi…; On success; On failure → Common fault |

### External systems it talks to

| System | Address | Used by |
|---|---|---|
| Alerting service | alerts.acme.com | POST /orders |
| api.dhl.com | called from Java `ShipmentRouterMediator` | POST /orders |
| apis.fedex.com | called from Java `ShipmentRouterMediator` | POST /orders |
| Customer service | crm.acme.internal | GET /customers/{id}/profile, POST /orders |
| Database `jdbc/OrdersDB` | JDBC | Order file, Stale order cleanup |
| Dynamic URL | `{uri.var.target}` (decided at runtime) | PUT /orders/{orderId}/cancel |
| email connector | connection `SMTP_CONN` | Order file |
| fraud.vendor.com | called from Java `FraudCheckMediator` (JAR) | PUT /orders/{orderId}/cancel |
| Inventory service | inventory-1:9090, inventory-2:9090 | POST /orders |
| Invoice soap service | legacy-erp.acme.internal:8280 | Legacy invoice |
| loyalty-svc | loyalty-svc | GET /customers/{id}/profile |
| Notification service | notify.acme.com | Notification forwarder |
| onlinetools.ups.com | called from Java `ShipmentRouterMediator` | POST /orders |
| orders-db-svc:8080 | orders-db-svc:8080 | GET /orders/{orderId} |
| Payment service | pay-dr.acme.com, pay-primary.acme.com | POST /orders |
| rates.acme.internal | called from Java `CarrierRateClient` | POST /orders |
| Shipment service | `{uri.var.carrierUrl}/shipments` (decided at runtime) | GET /orders/{orderId}, POST /orders |

## Flows

### Customer — `GET /customers/{id}/profile`
_Trigger: REST API_

1. **Auth** _(shared step, see below)_: Jwt validator; Checks `AUTH_STATUS` is `VALID` (set by Jwt validator)
2. **In parallel:**
   - Branch 1:
      - **Calls** **Customer** service (GET `https://crm.acme.internal/api/customers/{uri.var.customerId}`)
   - Branch 2:
      - **Calls** GET `http://loyalty-svc/points/{uri.var.id}`
3. **Waits for all responses** (max 10s) and combines them, then:
   - **Transforms** the data with mapping `ProfileMapping` (JSON → JSON)
   - **Responds** to the client
4. **If an error occurs** → **Common fault** _(shared step, see below)_: Depending on `ERROR_CODE`; Responds to the client

### Order — `POST /orders`
_Trigger: REST API_

1. **Auth** _(shared step, see below)_: Jwt validator; Checks `AUTH_STATUS` is `VALID` (set by Jwt validator)
2. **Validate order**:
   - Captures `ORDER_ID` ← request field `orderId`
   - **Order validation** _(custom Java `OrderValidationMediator`)_: Reads the message payload; outputs `ITEM_COUNT`, `ORDER_VALID`, `VALIDATION_ERRORS`
      - Configured with maxItems=`50`, allowedCountries=`US,CA,GB,DE`, strictMode=`true`
      - Checks / failure reasons in code: "orderId is required"; "customerId is required"; "at least one item is required"; "too many items (max …"; "shipping country not supported …"; "invalid coupon code format"; "invalid sku …"; "invalid quantity for …"
   - **If** `ORDER_VALID` is false _(set by Order validation)_:
      - **Responds** to the client with HTTP 400: JSON {errors}
3. **Enrich customer**:
   - Saves the current message as `ORIGINAL_ORDER`
   - Captures `uri.var.customerId` ← request field `customerId`
   - **Calls** **Customer** service (GET `https://crm.acme.internal/api/customers/{uri.var.customerId}`)
   - Captures `CUSTOMER_TIER` ← request field `tier`, `CUSTOMER_EMAIL` ← request field `email`
   - Restores the message saved in `ORIGINAL_ORDER`
4. **Inventory check**:
   - **For each** item in request field `items` (in parallel):
      - **Calls** **Inventory** service (load-balanced across POST `http://inventory-1:9090/stock/check` / POST `http://inventory-2:9090/stock/check`), sending JSON {sku, qty}
   - **Waits for all responses** (max 15s) and combines them, then:
      - **Inventory result**:
         - Runs inline js script that decides `INVENTORY_OK`, `REJECT_REASON`
         - Restores the message saved in `ORIGINAL_ORDER`
5. **Checks** whether `INVENTORY_OK = 'true'` _(set by inline script)_
   - **Yes →**
      - **Pricing calculator** _(custom Java `PricingCalculatorMediator`)_: Reads the message payload; queries the database (PRODUCTS, TIER_DISCOUNTS); rewrites the message payload; outputs `CURRENCY`, `TOTAL_AMOUNT`
         - Configured with dataSourceName=`jdbc/OrdersDB`, currency=`USD`
         - Checks / failure reasons in code: "Pricing failed for order …"; "Unknown SKU …"
         - On unexpected errors it jumps to the error handler
      - **Payment**:
         - **Calls** **Payment** service (with failover between POST `https://pay-primary.acme.com/v2/charges` / POST `https://pay-dr.acme.com/v2/charges`), sending JSON {orderId, amount, currency, customer} (with header `Idempotency-Key`)
         - **Checks** whether `HTTP status` is 2xx
            - **Yes →**
               - Captures `PAYMENT_REF` ← request field `paymentRef`
            - **No →**
               - **Payment error** _(shared step, see below)_: Alert; Responds to the client with HTTP 402
         - If anything fails here → **Payment error**
      - **Shipment router** _(custom Java `ShipmentRouterMediator`)_: Keeps an in-memory cache; calls an external HTTP service (rates.acme.internal) (via `CarrierRateClient`); outputs `CARRIER`, `uri.var.carrierUrl`
         - Configured with defaultCarrier=`DHL`
      - **Calls** **Shipment** service (POST `{uri.var.carrierUrl}/shipments`)
      - **In the background** (main flow continues):
         - **Queues** JSON {to, template="ORDER_CONFIRMED", orderId} in `NotificationStore` for asynchronous delivery (delivered by **Notification forwarder** to **Notification** service)
      - **Responds** to the client with HTTP 201
   - **No →**
      - **Responds** to the client with HTTP 409: JSON {status="REJECTED", reason, orderId}
6. **If an error occurs** → **Common fault** _(shared step, see below)_: Depending on `ERROR_CODE`; Responds to the client

### Order — `GET /orders/{orderId}`
_Trigger: REST API_

1. **Auth** _(shared step, see below)_: Jwt validator; Checks `AUTH_STATUS` is `VALID` (set by Jwt validator)
2. **Returns a cached response** if one exists (kept for 120s)
3. **Calls** GET `http://orders-db-svc:8080/orders/{uri.var.orderId}`
4. **Depending on** request field `status`:
   - **When** `SHIPPED`:
      - **Calls** **Shipment** service (POST `{uri.var.carrierUrl}/shipments`)
   - **When** `CANCELLED` or `FAILED`:
      - Sets the response status to HTTP 410
5. **Caches** the response for later requests
6. **Responds** to the client
7. **If an error occurs** → **Common fault** _(shared step, see below)_: Depending on `ERROR_CODE`; Responds to the client

### Order — `PUT /orders/{orderId}/cancel`
_Trigger: REST API_

1. **Auth** _(shared step, see below)_: Jwt validator; Checks `AUTH_STATUS` is `VALID` (set by Jwt validator)
2. **Fraud check** _(custom Java, compiled JAR only `FraudCheckMediator`)_: Calls an external HTTP service (fraud.vendor.com); works with properties `FRAUD_BLOCKED`, `FRAUD_CHECK_ERROR`, `FRAUD_SCORE`, `ORDER_ID`
   - Configured with threshold=`0.8`
   - **Can stop the whole flow** (returns false)
3. **Retry call** (endpointUrl=http://orders-db-svc:8080/orders/cancel, maxRetries=3):
   - Captures `uri.var.target` ← `param endpointUrl`
   - **Calls** PUT `{uri.var.target}`
   - **If** `HTTP status` is 5xx:
      - **Alert** (severity=MEDIUM, message=Retry exhausted) _(shared step, see below)_: Calls Alerting service
4. **Responds** to the client

### Legacy invoice
_Trigger: SOAP/HTTP service (http https)_

1. **Validates** the request against schema `InvoiceSchema`
   - If invalid:
      - **Returns a SOAP fault**: "Invalid invoice request"
      - **Responds** to the client
2. **Transforms** the message with XSLT `InvoiceTransform`
3. **Forwards** the request to **Invoice soap** service (`http://legacy-erp.acme.internal:8280/services/InvoiceService` (SOAP)) (with header `Action`)
4. **When the backend responds:**
   - Captures `invoiceNo` ← `//ns:invoiceNumber`
   - **Sends the response back** to the client
5. **If an error occurs** → **Common fault** _(shared step, see below)_: Depending on `ERROR_CODE`; Responds to the client

### Order file
_Trigger: FILE listener on `file:///data/orders/in`, every 10s_

1. Picks up `text/csv` files (afterwards: MOVE)
2. **Transforms** the data with mapping `CsvToOrder` (CSV → JSON)
3. **For each** item in request field `orders` (one by one):
   - **Order validation** _(custom Java `OrderValidationMediator`)_: Reads the message payload; outputs `ITEM_COUNT`, `ORDER_VALID`, `VALIDATION_ERRORS`
      - Configured with maxItems=`200`, strictMode=`false`
      - Checks / failure reasons in code: "orderId is required"; "customerId is required"; "at least one item is required"; "too many items (max …"; "shipping country not supported …"; "invalid coupon code format"; "invalid sku …"; "invalid quantity for …"
   - **Writes to** database `jdbc/OrdersDB`: `INSERT INTO BULK_ORDERS (ORDER_ID, PAYLOAD, STATUS) VALUES (?, ?, 'RECEIVED')`
4. **Email connector**: send (to=ops@acme.com, subject=Bulk order file processed, content={$trp:FILE_NAME})
5. **Ends** processing (nothing more is sent)
6. **If an error occurs** → **Common fault** _(shared step, see below)_: Depending on `ERROR_CODE`; Responds to the client

### Stale order cleanup
_Trigger: Scheduled daily at 02:00_

1. **Reads from** database `jdbc/OrdersDB`: `SELECT COUNT(*) AS CNT FROM ORDERS WHERE STATUS='PENDING' AND CREATED_AT < NOW() - INTERVAL 2 DAY`
2. **If** `STALE_COUNT > 0` _(set by database lookup)_:
   - **Alert** (severity=LOW, message=Stale orders found) _(shared step, see below)_: Calls Alerting service
3. **Ends** processing (nothing more is sent)

### Notification forwarder
_Trigger: Queue consumer on `NotificationStore`, every 2s_

1. Takes each message from `NotificationStore` and **delivers** it to **Notification** service (POST `https://notify.acme.com/api/send`), retrying up to 5 times
2. **On success:**
   - **Ends** processing (nothing more is sent)
3. **On failure** → **Common fault** _(shared step, see below)_: Depending on `ERROR_CODE`; Responds to the client

## Shared steps
_Used from several places; described once here._

### Auth
_sequence `AuthSeq` — used by: Customer, Order_

1. **Jwt validator** _(custom Java `JwtValidatorMediator`)_: Reads HTTP header `Authorization`; does cryptographic checks/encoding; loads keys/files (via `KeyStoreUtil`); outputs `AUTH_ERROR`, `AUTH_SCOPES`, `AUTH_STATUS`, `AUTH_SUBJECT`
   - Configured with issuer=`https://idp.acme.com`, audience=`order-api`, publicKeyAlias=`idp-signing`, clockSkewSeconds=`30`
   - Checks / failure reasons in code: "Missing bearer token"; "Malformed token"; "Invalid signature"; "Issuer/audience mismatch"; "Token expired"; "Error while validating JWT"
   - On unexpected errors it jumps to the error handler
2. **Checks** whether `AUTH_STATUS` is `VALID` _(set by Jwt validator)_; **if not**:
   - **Responds** to the client with HTTP 401: JSON {error="unauthorized"}
3. If anything fails here → **Common fault**

### Common fault
_sequence `CommonFaultSeq` — used by: Auth, Customer, Legacy invoice, Notification forwarder, Order, Order file_

1. **Depending on** `ERROR_CODE`:
   - **When** `101503` or `101504` or `101505`:
      - Sets the response status to HTTP 503
   - **Otherwise:**
      - Sets the response status to HTTP 500
2. **Responds** to the client: JSON {error, code}

### Payment error
_sequence `PaymentErrorSeq` — used by: Payment_

1. **Alert** (severity=HIGH, message={$ctx:ERROR_MESSAGE}) _(shared step, see below)_: Calls Alerting service
2. **Responds** to the client with HTTP 402: JSON {status="PAYMENT_FAILED", orderId}

### Alert (severity, message)
_template `AlertTemplate` — used by: Payment error, Retry call, Stale order cleanup_

1. **Calls** **Alerting** service (POST `https://alerts.acme.com/hooks/integration`)

## Custom Java mediators

### Audit trail (`AuditTrailMediator`)

Reads/writes local files.

- **Used in:** ⚠ nowhere (unused code)
- **Settings:** auditFile
- **Needs:** `AUTH_SUBJECT`, `ORDER_ID`

### Jwt validator (`JwtValidatorMediator`)

Reads HTTP header `Authorization`; does cryptographic checks/encoding; loads keys/files (via `KeyStoreUtil`); outputs `AUTH_ERROR`, `AUTH_SCOPES`, `AUTH_STATUS`, `AUTH_SUBJECT`.

- **Used in:** Auth
- **Settings:** audience, clockSkewSeconds, issuer, publicKeyAlias
- **Needs:** HTTP header `Authorization`
- **Rules / failure reasons:** "Missing bearer token"; "Malformed token"; "Invalid signature"; "Issuer/audience mismatch"; "Token expired"; "Error while validating JWT"

### Legacy discount (`LegacyDiscountMediator`)

Reads JVM system properties / environment; outputs `DISCOUNT_PCT`.

- **Used in:** Old pricing
- **Stops the flow when:** `System.getProperty("legacy.discount.enabled") == null`

### Order validation (`OrderValidationMediator`)

Reads the message payload; outputs `ITEM_COUNT`, `ORDER_VALID`, `VALIDATION_ERRORS`.

- **Used in:** File order process, Validate order
- **Settings:** allowedCountries, maxItems, strictMode
- **Rules / failure reasons:** "orderId is required"; "customerId is required"; "at least one item is required"; "too many items (max …"; "shipping country not supported …"; "invalid coupon code format"; "invalid sku …"; "invalid quantity for …"

### Pricing calculator (`PricingCalculatorMediator`)

Reads the message payload; queries the database (PRODUCTS, TIER_DISCOUNTS); rewrites the message payload; outputs `CURRENCY`, `TOTAL_AMOUNT`.

- **Used in:** Order
- **Settings:** currency, dataSourceName
- **Needs:** `CUSTOMER_TIER`, `ORDER_ID`
- **Rules / failure reasons:** "Pricing failed for order …"; "Unknown SKU …"

### Shipment router (`ShipmentRouterMediator`)

Keeps an in-memory cache; calls an external HTTP service (rates.acme.internal) (via `CarrierRateClient`); outputs `CARRIER`, `uri.var.carrierUrl`.

- **Used in:** Order
- **Settings:** defaultCarrier
- **Needs:** `SHIP_COUNTRY`, `TOTAL_AMOUNT`

### Fraud check (`FraudCheckMediator`)

Calls an external HTTP service (fraud.vendor.com); works with properties `FRAUD_BLOCKED`, `FRAUD_CHECK_ERROR`, `FRAUD_SCORE`, `ORDER_ID`.

- **Used in:** Order
- **Can stop the flow** (returns false)
- _No source code; summary based on compiled class in `acme-fraud-mediator-2.1.0.jar`._

## Things to note

- **Tax calc** (`TaxCalcSeq`) is used by Old pricing but does not exist in this project.
- Sequence **Old pricing** (`OldPricingSeq`) is never used.
- Endpoint **Old crm** (`OldCrmEP`) is never used.
- Java mediator **Audit trail** exists in code but no flow uses it.

