# README: working_formated.py - Line by Line Explanation

## Overview
This script performs **structured streaming** to transform CrowdStrike security events into OCSF (Open Cybersecurity Schema Framework) format for **Account Change** events. It processes events in real-time from a Delta table, classifies them by activity type, and writes standardized OCSF-compliant data to a target table with checkpointing for fault tolerance.

---

## Line-by-Line Explanation

### **Lines 1-2: Imports**
```python
from pyspark.sql import functions as F, types as T
import argparse
```
- **`functions as F`**: Imports all PySpark SQL functions (col, lit, when, etc.) with shorthand `F`
- **`types as T`**: Imports Spark data types (StringType, StructType, etc.)
- **`argparse`**: Python library for parsing command-line arguments

---

### **Lines 4-7: Default Configuration**
```python
catalog_name = "security_dev"
target_table_name = "account_change"
source_table_name = "crowdstrike_log_buffer"
```
- Sets default values for catalog, target table, and source table names
- These can be overridden by command-line arguments

---

### **Lines 9-14: Command-Line Argument Parsing**
```python
parser = argparse.ArgumentParser()
parser.add_argument("--catalog_name", type=str, required=True)
parser.add_argument("--target_table_name", type=str, required=True)
args, unknown = parser.parse_known_args()
catalog_name = args.catalog_name
target_table_name = args.target_table_name
```
- **`ArgumentParser()`**: Creates argument parser object
- **`add_argument(...)`**: Defines required CLI arguments:
  - `--catalog_name`: Catalog/database name (e.g., "security_dev")
  - `--target_table_name`: Target table name (e.g., "account_change")
- **`parse_known_args()`**: Parses arguments, returns known args and unknown args
- **Lines 13-14**: Overrides default values with CLI arguments

---

### **Line 16: Checkpoint Location**
```python
checkpoint_location = f"/Volumes/{catalog_name}/bronze/metadata/checkpoints/ocsf/{target_table_name}/crowdstrike/"
```
- **`f"...{variable}..."`**: F-string formatting for dynamic path
- Defines checkpoint location for streaming job recovery
- Checkpoints store streaming state for fault tolerance

---

### **Lines 20-23: Logging/Print Statements**
```python
print(f"[INFO] Using catalog: {catalog_name}")
print(f"[INFO] source table name: {source_table_name}")
print(f"[INFO] target table name: {target_table_name}")
print(f"[INFO] checkpoint location: {checkpoint_location}")
```
- Prints configuration information for debugging/monitoring
- Shows what catalog, tables, and checkpoint path are being used

---

### **Lines 25-26: Table Path Construction**
```python
buffer_table = f"{catalog_name}.silver.{source_table_name}"
target_table = f"{catalog_name}.silver.{target_table_name}"
```
- Constructs full table paths using three-level namespace: `catalog.schema.table`
- **`buffer_table`**: Source table (e.g., "security_dev.silver.crowdstrike_log_buffer")
- **`target_table`**: Destination table (e.g., "security_dev.silver.account_change")

---

### **Line 29: Disable Schema Auto-Merge**
```python
spark.conf.set("spark.databricks.delta.schema.autoMerge.enabled", "false")
```
- **`spark.conf.set(...)`**: Sets Spark configuration
- Disables Delta schema auto-merge to prevent unexpected schema changes
- Ensures strict schema enforcement for streaming writes

---

### **Lines 31-91: Event Type Constants**

#### **Lines 32-36: Account Create Events**
```python
ACCOUNT_CREATE = [
    "opendirectorycreateuser",
    "useraccountcreated",
    "activedirectoryaccountcreated"
]
```
- Defines list of event names that indicate account creation
- Used for classification logic

#### **Lines 38-42: Account Delete Events**
```python
ACCOUNT_DELETE = [
    "opendirectorydeleteuser",
    "useraccountdeleted",
    "activedirectoryaccountdeleted"
]
```
- Defines list of event names that indicate account deletion

#### **Lines 44-46: Account Disable Events**
```python
ACCOUNT_DISABLE = [
    "activedirectoryaccountdisabled"
]
```
- Direct disable events (not requiring action type check)

#### **Lines 48-50: Account Enable Events**
```python
ACCOUNT_ENABLE = [
    "activedirectoryaccountenabled"
]
```
- Direct enable events (not requiring action type check)

#### **Lines 52-55: Account Lock Events**
```python
ACCOUNT_LOCK = [
    "activedirectoryauditusermodified",
    "activedirectoryaccountlocked"
]
```
- Events that indicate account locking
- Note: `activedirectoryauditusermodified` always maps to Lock

#### **Lines 57-62: Account Other Events**
```python
ACCOUNT_OTHER = [
    "localwindowsuserupdate",
    "activedirectoryaccountnameupdate",
    "activedirectoryaccountdepartmentupdate",
    "activedirectoryaccountouupdate"
]
```
- Miscellaneous account update events (name, department, OU changes)

#### **Lines 64-67: Account Password Change Events**
```python
ACCOUNT_PASSWORD_CHANGE = [
    "opendirectorypasswordmodification",
    "activedirectoryaccountpasswordupdate"
]
```
- Direct password change events (not requiring action type check)

#### **Lines 69-71: Account Unlock Events**
```python
ACCOUNT_UNLOCK = [
    "activedirectoryaccountunlocked"
]
```
- Direct unlock events

#### **Lines 73-79: AD Audit Events (Require Action Type Check)**
```python
ACCOUNT_AD_AUDIT_EVENTS = [
    "activedirectoryauditgroupmembermodified",
    "activedirectoryauditusermodified",
    "activedirectoryauditpasswordmodificationattempt",
    "activedirectoryauditgroupmodified"
]
```
- Events that require checking `ActiveDirectoryAuditActionType` to determine activity
- Same event can map to different activities based on action type

#### **Lines 81-87: IDP Policy Events**
```python
ACCOUNT_IDP_EVENTS = [
    "idppolicyaccounteventrulematch",
    "idppolicyalertrulematch",
    "idppolicycloudaccessrulematch",
    "idppolicyfederatedaccessrulematch"
]
```
- Identity Provider policy events that require checking `IdpPolicyRuleAction`

#### **Lines 89-91: Combined Event List**
```python
ACCOUNT_ALL = (ACCOUNT_CREATE + ACCOUNT_DELETE + ACCOUNT_DISABLE + ACCOUNT_ENABLE + 
               ACCOUNT_LOCK + ACCOUNT_OTHER + ACCOUNT_PASSWORD_CHANGE + ACCOUNT_UNLOCK + 
               ACCOUNT_AD_AUDIT_EVENTS + ACCOUNT_IDP_EVENTS)
```
- Combines all event lists into single list for filtering
- Used to filter source data to only account change events

---

### **Lines 93-101: OCSF Configuration Dictionary**
```python
OCSF_CONFIG = {
    'category_uid': 3,
    'category_name': 'Identity & Access Management',
    'class_uid': 3001,
    'class_name': 'Account Change',
    'severity_id': 0,
    'severity': 'Unknown'
}
```
- **`category_uid: 3`**: OCSF Category 3 = Identity & Access Management (CORRECT - fixed from unformated.py)
- **`category_name`**: Human-readable category name
- **`class_uid: 3001`**: OCSF Class 3001 = Account Change
- **`class_name`**: Human-readable class name
- **`severity_id`**: Default severity (0 = Unknown)
- Centralized configuration for easy maintenance

---

### **Lines 103-165: Activity Mappings Dictionary**
```python
ACTIVITY_MAPPINGS = {
    'CREATE': {
        'type_uid': 300101,
        'type_name': 'Account Change: Create',
        'activity_id': 1,
        'activity_name': 'Create'
    },
    ...
}
```
- Dictionary mapping activity names to OCSF type information
- Each activity has:
  - **`type_uid`**: OCSF type identifier (e.g., 300101)
  - **`type_name`**: Human-readable type name
  - **`activity_id`**: OCSF activity identifier (e.g., 1)
  - **`activity_name`**: Human-readable activity name
- Used instead of hardcoded values for maintainability

#### **All Activity Mappings:**
- **CREATE**: type_uid 300101, activity_id 1
- **ENABLE**: type_uid 300102, activity_id 2
- **PASSWORD_CHANGE**: type_uid 300103, activity_id 3
- **PASSWORD_RESET**: type_uid 300104, activity_id 4
- **DISABLE**: type_uid 300105, activity_id 5
- **DELETE**: type_uid 300106, activity_id 6
- **LOCK**: type_uid 300109, activity_id 9
- **UNLOCK**: type_uid 300112, activity_id 12
- **OTHER**: type_uid 300199, activity_id 99
- **UNKNOWN**: type_uid 300100, activity_id 0

---

### **Lines 167-339: account_change_type() Function**

#### **Function Definition (Line 168)**
```python
def account_change_type(event_name, ad_action_type, idp_policy_rule_action):
```
- Same logic as `unformated.py` but uses constants and mappings
- Takes three column expressions, returns struct with OCSF type info

#### **Lines 170-179: CREATE Mapping**
```python
F.when(
    event_name.isin(ACCOUNT_CREATE),
    F.struct(
        F.lit(ACTIVITY_MAPPINGS['CREATE']['type_uid']).alias("type_uid"), 
        F.lit(ACTIVITY_MAPPINGS['CREATE']['type_name']).alias("type_name"),
        F.lit(ACTIVITY_MAPPINGS['CREATE']['activity_id']).alias("activity_id"), 
        F.lit(ACTIVITY_MAPPINGS['CREATE']['activity_name']).alias("activity_name")
    )
)
```
- Uses `ACCOUNT_CREATE` constant instead of hardcoded list
- Uses `ACTIVITY_MAPPINGS` dictionary instead of hardcoded values
- **`F.when(...)`**: PySpark conditional (using `F` prefix)
- **`F.struct(...)`**: Creates struct column
- **`F.lit(...)`**: Creates literal value

#### **Lines 180-189: DELETE Mapping**
```python
.when(
    event_name.isin(ACCOUNT_DELETE),
    F.struct(
        F.lit(ACTIVITY_MAPPINGS['DELETE']['type_uid']).alias("type_uid"), 
        ...
    )
)
```
- Similar pattern for DELETE events

#### **Lines 190-209: DISABLE Mapping**
```python
.when(
    event_name.isin(ACCOUNT_AD_AUDIT_EVENTS) & (ad_action_type == "128"),
    F.struct(...)
)
.when(
    event_name.isin(ACCOUNT_DISABLE),
    F.struct(...)
)
```
- **First condition**: AD audit events with action type "128" (Disable)
- **Second condition**: Direct disable events
- Both use `ACTIVITY_MAPPINGS['DISABLE']`

#### **Lines 210-229: ENABLE Mapping**
```python
.when(
    event_name.isin(ACCOUNT_AD_AUDIT_EVENTS) & (ad_action_type == "64"),
    F.struct(...)
)
.when(
    event_name.isin(ACCOUNT_ENABLE),
    F.struct(...)
)
```
- Checks for action type "64" (Enable) or direct enable events

#### **Lines 230-259: LOCK Mapping**
```python
.when(
    event_name.isin([e for e in ACCOUNT_AD_AUDIT_EVENTS if e != "activedirectoryauditusermodified"]) & (ad_action_type == "256"),
    F.struct(...)
)
.when(
    event_name == "activedirectoryauditusermodified",
    F.struct(...)
)
.when(
    event_name.isin([e for e in ACCOUNT_LOCK if e != "activedirectoryauditusermodified"]),
    F.struct(...)
)
```
- **First condition**: AD audit events (excluding `activedirectoryauditusermodified`) with action "256"
- **Second condition**: `activedirectoryauditusermodified` always maps to Lock (special case)
- **Third condition**: Other direct lock events
- **`[e for e in ... if e != ...]`**: List comprehension to exclude specific event

#### **Lines 260-269: OTHER Mapping**
```python
.when(
    event_name.isin(ACCOUNT_OTHER),
    F.struct(...)
)
```
- Maps miscellaneous update events

#### **Lines 270-289: PASSWORD_CHANGE Mapping**
```python
.when(
    event_name.isin(ACCOUNT_AD_AUDIT_EVENTS) & (ad_action_type == "16"),
    F.struct(...)
)
.when(
    event_name.isin(ACCOUNT_PASSWORD_CHANGE),
    F.struct(...)
)
```
- Checks for action type "16" (Password Change) or direct password change events

#### **Lines 290-309: PASSWORD_RESET Mapping**
```python
.when(
    event_name.isin(ACCOUNT_AD_AUDIT_EVENTS) & (ad_action_type == "32"),
    F.struct(...)
)
.when(
    event_name.isin(ACCOUNT_IDP_EVENTS) & (idp_policy_rule_action == "8"),
    F.struct(...)
)
```
- Checks for action type "32" (Password Reset) or IDP policy action "8"

#### **Lines 310-329: UNLOCK Mapping**
```python
.when(
    event_name.isin(ACCOUNT_AD_AUDIT_EVENTS) & (ad_action_type == "512"),
    F.struct(...)
)
.when(
    event_name.isin(ACCOUNT_UNLOCK),
    F.struct(...)
)
```
- Checks for action type "512" (Unlock) or direct unlock events

#### **Lines 330-338: UNKNOWN (Default)**
```python
.otherwise(
    F.struct(
        F.lit(ACTIVITY_MAPPINGS['UNKNOWN']['type_uid']).alias("type_uid"), 
        ...
    )
)
```
- Default case for unmatched events

---

### **Lines 341-375: Streaming DataFrame Creation**

#### **Line 342: Read Stream**
```python
df = spark.readStream.table(buffer_table)\
```
- **`readStream`**: Creates streaming DataFrame (not batch)
- **`.table(...)`**: Reads from Delta table as stream
- **`\`**: Line continuation for multi-line statement

#### **Lines 343-345: Filter Events**
```python
.filter(
    F.col("event_name").isin(ACCOUNT_ALL)
)\
```
- Filters to only account change events using `ACCOUNT_ALL` constant
- **`F.col(...)`**: Column reference using `F` prefix

#### **Lines 346-375: Select Columns**
```python
.select(F.col("ocsf_time").alias("time"),
        F.col("ocsf_end_time").alias("end_time"),
        F.col("ocsf_start_time").alias("start_time"),
        F.col("ocsf_status_code").alias("status_code"),
        F.col("ocsf_status").alias("status"),
        F.col("ocsf_status_detail").alias("status_detail"),
        F.col("ocsf_message").alias("message"),
        F.col("ocsf_device").alias("device"),
        F.col("ocsf_metadata").alias("metadata"),
        F.col("ocsf_actor").alias("actor"),
        F.col("ocsf_user_result").alias("user_result"),
        F.col("ocsf_policy").alias("policy"),
        F.col("ocsf_attacks").alias("attacks"),
        F.col("ocsf_action").alias("action"),
        F.col("ocsf_action_id").alias("action_id").cast("bigint"),
        F.col("ocsf_unmapped").alias("unmapped"),
        F.col("ocsf_cloud").alias("cloud"),
        F.col("event_name"),
        F.col("event_date"),
        F.col("source"),
        F.col("value_map"),
        F.col("raw_value"),
        F.col("osint"),
        F.col("severity_id"),
        F.col("value_map")["ActiveDirectoryAuditActionType"].alias("ActiveDirectoryAuditActionType"),
        F.col("value_map")["IdpPolicyRuleAction"].alias("IdpPolicyRuleAction"),
        F.col("processed_time").alias("observed_time")
    )
```
- **`.select(...)`**: Selects and renames OCSF fields
- **`.alias(...)`**: Renames columns to match OCSF schema
- **`.cast("bigint")`**: Casts `action_id` to bigint type
- Extracts fields needed for classification
- **`observed_time`**: Uses `processed_time` from buffer as observation timestamp

---

### **Lines 377-383: Apply Classification Function**
```python
df = df.withColumn("type_struct", account_change_type(
    F.col("event_name"),
    F.col("ActiveDirectoryAuditActionType"),
    F.col("IdpPolicyRuleAction")
))
```
- **`.withColumn(...)`**: Adds new column
- Applies `account_change_type()` function to classify events
- Creates `type_struct` column with OCSF type information

---

### **Lines 385-389: Extract Type Fields from Struct**
```python
df = df.withColumn("type_uid", F.col("type_struct.type_uid").cast("bigint"))
df = df.withColumn("type_name", F.col("type_struct.type_name"))
df = df.withColumn("activity_id", F.col("type_struct.activity_id").cast("bigint"))
df = df.withColumn("activity_name", F.col("type_struct.activity_name"))
```
- Extracts individual fields from `type_struct` using dot notation
- **`.cast("bigint")`**: Ensures numeric fields are bigint type
- Flattens struct into separate columns

---

### **Lines 391-395: Add OCSF Constants**
```python
df = df.withColumn("category_uid", F.lit(OCSF_CONFIG['category_uid']).cast("bigint"))
df = df.withColumn("category_name", F.lit(OCSF_CONFIG['category_name']))
df = df.withColumn("class_uid", F.lit(OCSF_CONFIG['class_uid']).cast("bigint"))
df = df.withColumn("class_name", F.lit(OCSF_CONFIG['class_name']))
```
- Adds OCSF category and class information from `OCSF_CONFIG` dictionary
- Uses constants instead of hardcoded values

---

### **Line 399: Extract User from Actor**
```python
df = df.withColumn("user", F.col("actor.user"))
```
- Extracts `user` object from nested `actor` struct
- **`actor.user`**: Dot notation to access nested field

---

### **Lines 410-444: Final Column Selection**
```python
final_columns = [
    "type_uid",
    "type_name",
    "activity_id",
    "activity_name",
    "actor",
    "attacks",
    "action",
    "action_id",
    "category_name",
    "category_uid",
    "class_name",
    "class_uid",
    "cloud",
    "device",
    "metadata",
    "user",
    "user_result",
    "policy",
    "time",
    "status",
    "start_time",
    "end_time",
    "severity_id",
    "status_code",
    "status_detail",
    "message",
    "unmapped",
    "event_date",
    "source",
    "osint",
    "observed_time"
]
```
- Defines list of final columns matching target table schema
- Order matches expected DDL schema

---

### **Line 448: Select Final Columns**
```python
df = df.select(*[col for col in final_columns if col in df.columns])
```
- **`*[...]`**: Unpacks list as arguments to `select()`
- **`[col for col in ... if col in df.columns]`**: List comprehension to only select columns that exist
- Handles cases where some columns might not exist

---

### **Lines 450-464: Schema Enforcement**
```python
table_schema = spark.table(target_table).schema
actor_schema = table_schema["actor"].dataType
device_schema = table_schema["device"].dataType
user_schema = table_schema["user"].dataType
user_result_schema = table_schema["user_result"].dataType
metadata_schema = table_schema["metadata"].dataType
attactks_schema = table_schema["attacks"].dataType
unmapped_schema = table_schema["unmapped"].dataType
df = df.withColumn("actor", F.from_json(F.to_json("actor"), actor_schema))
df = df.withColumn("device", F.from_json(F.to_json("device"), device_schema))
df = df.withColumn("user", F.from_json(F.to_json("user"), user_schema))
df = df.withColumn("user_result", F.from_json(F.to_json("user_result"), user_result_schema))
df = df.withColumn("metadata", F.from_json(F.to_json("metadata"), metadata_schema))
df = df.withColumn("attacks", F.from_json(F.to_json("attacks"), attactks_schema))
df = df.withColumn("unmapped", F.from_json(F.to_json("unmapped"), unmapped_schema))
```
- **`spark.table(...).schema`**: Reads target table schema
- **`table_schema["column"].dataType`**: Extracts data type for specific column
- **`F.to_json(...)`**: Converts struct to JSON string
- **`F.from_json(..., schema)`**: Converts JSON string back to struct with enforced schema
- Ensures complex types match target table schema exactly
- Prevents schema mismatch errors in streaming writes

---

### **Line 467: Add Processing Timestamp**
```python
df = df.withColumn("processed_time", F.current_timestamp())
```
- Adds `processed_time` column with current timestamp
- Tracks when the record was processed by this transformation

---

### **Lines 469-475: Write Stream to Table**
```python
query = (
        df.writeStream
            .option("checkpointLocation", checkpoint_location)
            .outputMode("append")
            .trigger(once=True)
            .toTable(target_table)
)
query.awaitTermination()
```
- **`writeStream`**: Creates streaming write operation
- **`.option("checkpointLocation", ...)`**: Sets checkpoint path for fault tolerance
- **`.outputMode("append")`**: Only appends new records (no updates/deletes)
- **`.trigger(once=True)`**: Processes one micro-batch then stops (good for scheduled jobs)
- **`.toTable(...)`**: Writes to Delta table
- **`.awaitTermination()`**: Blocks until streaming query completes
- Returns query object for monitoring

---

## Key Differences from unformated.py

1. **Streaming vs Batch**: Uses `readStream` instead of `spark.sql()`
2. **Checkpointing**: Enables fault tolerance with checkpoint location
3. **CLI Arguments**: Accepts command-line parameters for flexibility
4. **Constants**: Uses organized constants and dictionaries
5. **Correct Category**: Uses category_uid 3 (not 1)
6. **Schema Enforcement**: Enforces complex type schemas before write
7. **Production Ready**: Designed for scheduled/continuous processing

---

## OCSF Schema Reference

This script implements **OCSF Category 3: Identity & Access Management**, **Class 3001: Account Change**.

### Activity Type Mappings:
- **300101**: Account Change: Create (activity_id: 1)
- **300102**: Account Change: Enable (activity_id: 2)
- **300103**: Account Change: Password Change (activity_id: 3)
- **300104**: Account Change: Password Reset (activity_id: 4)
- **300105**: Account Change: Disable (activity_id: 5)
- **300106**: Account Change: Delete (activity_id: 6)
- **300109**: Account Change: Lock (activity_id: 9)
- **300112**: Account Change: Unlock (activity_id: 12)
- **300199**: Account Change: Other (activity_id: 99)
- **300100**: Account Change: Unknown (activity_id: 0)

---

## Active Directory Action Type Codes

- **"16"**: Password Change
- **"32"**: Password Reset
- **"64"**: Enable
- **"128"**: Disable
- **"256"**: Lock
- **"512"**: Unlock

---

## Usage

### Command-Line Execution:
```bash
python working_formated.py --catalog_name security_dev --target_table_name account_change
```

### In Databricks Notebook:
```python
%python
# Arguments are passed via widget or notebook parameters
dbutils.widgets.text("catalog_name", "security_dev")
dbutils.widgets.text("target_table_name", "account_change")
```

### Scheduled Job:
- Configure as Databricks job with `trigger(once=True)`
- Runs on schedule, processes new events since last run
- Checkpoint ensures no duplicate processing

---

## Checkpoint Location

Checkpoints are stored at:
```
/Volumes/{catalog_name}/bronze/metadata/checkpoints/ocsf/{target_table_name}/crowdstrike/
```

**Important**: Never delete checkpoint directories - they track processed offsets!
