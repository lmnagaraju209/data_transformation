# README: working_new_formated.py - Line by Line Explanation

## Overview
This script performs **structured streaming** to transform CrowdStrike security events into OCSF (Open Cybersecurity Schema Framework) format for **Memory Activity** events. It processes events in real-time from a Delta table, classifies them by activity type, and writes standardized OCSF-compliant data to a target table with checkpointing for fault tolerance.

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
target_table_name = "memory_activity"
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
  - `--target_table_name`: Target table name (e.g., "memory_activity")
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
- **`target_table`**: Destination table (e.g., "security_dev.silver.memory_activity")

---

### **Line 29: Disable Schema Auto-Merge**
```python
spark.conf.set("spark.databricks.delta.schema.autoMerge.enabled", "false")
```
- **`spark.conf.set(...)`**: Sets Spark configuration
- Disables Delta schema auto-merge to prevent unexpected schema changes
- Ensures strict schema enforcement for streaming writes

---

### **Lines 31-84: Event Type Constants**

#### **Lines 32-35: Memory Allocate Page Events**
```python
MEMORY_ALLOCATE_PAGE = [
    "syntheticvirtualmemoryarea",
    "allocvmetw"
]
```
- Defines list of event names that indicate memory page allocation

#### **Lines 37-40: Memory Buffer Overflow Events**
```python
MEMORY_BUFFER_OVERFLOW = [
    "heapsprayattempt",
    "sehoverwriteattempt"
]
```
- Defines list of event names that indicate buffer overflow attacks

#### **Lines 42-44: Memory Delete Page Events**
```python
MEMORY_DELETE_PAGE = [
    "nullpageunmapattempt"
]
```
- Defines list of event names that indicate memory page deletion

#### **Lines 46-49: Memory Disable DEP Events**
```python
MEMORY_DISABLE_DEP = [
    "userexceptiondep",
    "aslrbypassattempt"
]
```
- Defines list of event names that indicate DEP (Data Execution Prevention) bypass

#### **Lines 51-57: Memory Modify Page Events**
```python
MEMORY_MODIFY_PAGE = [
    "kernelcallbacktablepatch",
    "kernelcallbacktableupdate",
    "memorylocked",
    "nullpageprotectionmodificationattempt",
    "protectvmetw"
]
```
- Defines list of event names that indicate memory page modification

#### **Lines 59-62: Memory Other Events**
```python
MEMORY_OTHER = [
    "memoryadvise",
    "memoryclassificationtelemetry"
]
```
- Defines list of miscellaneous memory events

#### **Lines 64-66: Memory Read Events**
```python
MEMORY_READ = [
    "remoteprocessmemoryread"
]
```
- Defines list of direct memory read events

#### **Lines 68-70: Memory Write Events**
```python
MEMORY_WRITE = [
    "remoteprocessmemorywrite"
]
```
- Defines list of direct memory write events

#### **Lines 72-75: Virtual Memory Area Events**
```python
MEMORY_VMA_EVENTS = [
    "virtualmemoryarea"
]
```
- Events that require checking `MemoryProtectionFlags` to determine activity
- Same event can map to different activities based on protection flags

#### **Lines 77-80: Thread Mismatch Events**
```python
MEMORY_THREAD_MISMATCH_EVENTS = [
    "threadpreviousmodemismatch"
]
```
- Events that require checking `ThreadPreviousModeMismatchOperation` to determine activity

#### **Lines 82-84: Combined Event List**
```python
MEMORY_ALL = (MEMORY_ALLOCATE_PAGE + MEMORY_BUFFER_OVERFLOW + MEMORY_DELETE_PAGE + 
              MEMORY_DISABLE_DEP + MEMORY_MODIFY_PAGE + MEMORY_OTHER + MEMORY_READ + 
              MEMORY_WRITE + MEMORY_VMA_EVENTS + MEMORY_THREAD_MISMATCH_EVENTS)
```
- Combines all event lists into single list for filtering
- Used to filter source data to only memory activity events

---

### **Lines 86-94: OCSF Configuration Dictionary**
```python
OCSF_CONFIG = {
    'category_uid': 1,
    'category_name': 'System Activity',
    'class_uid': 1004,
    'class_name': 'Memory Activity',
    'severity_id': 0,
    'severity': 'Unknown'
}
```
- **`category_uid: 1`**: OCSF Category 1 = System Activity (CORRECT - fixed from new_unformated.py)
- **`category_name`**: Human-readable category name
- **`class_uid: 1004`**: OCSF Class 1004 = Memory Activity
- **`class_name`**: Human-readable class name
- **`severity_id`**: Default severity (0 = Unknown)
- Centralized configuration for easy maintenance

---

### **Lines 96-152: Activity Mappings Dictionary**
```python
ACTIVITY_MAPPINGS = {
    'ALLOCATE_PAGE': {
        'type_uid': 100401,
        'type_name': 'Memory Activity: Allocate Page',
        'activity_id': 1,
        'activity_name': 'Allocate Page'
    },
    ...
}
```
- Dictionary mapping activity names to OCSF type information
- Each activity has:
  - **`type_uid`**: OCSF type identifier (e.g., 100401)
  - **`type_name`**: Human-readable type name
  - **`activity_id`**: OCSF activity identifier (e.g., 1)
  - **`activity_name`**: Human-readable activity name
- Used instead of hardcoded values for maintainability

#### **All Activity Mappings:**
- **ALLOCATE_PAGE**: type_uid 100401, activity_id 1
- **MODIFY_PAGE**: type_uid 100402, activity_id 2
- **DELETE_PAGE**: type_uid 100403, activity_id 3
- **BUFFER_OVERFLOW**: type_uid 100404, activity_id 4
- **DISABLE_DEP**: type_uid 100405, activity_id 5
- **READ**: type_uid 100407, activity_id 7
- **WRITE**: type_uid 100408, activity_id 8
- **OTHER**: type_uid 100499, activity_id 99
- **UNKNOWN**: type_uid 100400, activity_id 0

---

### **Lines 154-296: memory_activity_type() Function**

#### **Function Definition (Line 155)**
```python
def memory_activity_type(event_name, memory_protection_flags, thread_prev_mode_mismatch_op):
```
- Same logic as `new_unformated.py` but uses constants and mappings
- Takes three column expressions, returns struct with OCSF type info

#### **Lines 157-166: ALLOCATE_PAGE Mapping**
```python
F.when(
    event_name.isin(MEMORY_ALLOCATE_PAGE),
    F.struct(
        F.lit(ACTIVITY_MAPPINGS['ALLOCATE_PAGE']['type_uid']).alias("type_uid"), 
        F.lit(ACTIVITY_MAPPINGS['ALLOCATE_PAGE']['type_name']).alias("type_name"),
        F.lit(ACTIVITY_MAPPINGS['ALLOCATE_PAGE']['activity_id']).alias("activity_id"), 
        F.lit(ACTIVITY_MAPPINGS['ALLOCATE_PAGE']['activity_name']).alias("activity_name")
    )
)
```
- Uses `MEMORY_ALLOCATE_PAGE` constant instead of hardcoded list
- Uses `ACTIVITY_MAPPINGS` dictionary instead of hardcoded values
- **`F.when(...)`**: PySpark conditional (using `F` prefix)
- **`F.struct(...)`**: Creates struct column
- **`F.lit(...)`**: Creates literal value

#### **Lines 167-176: BUFFER_OVERFLOW Mapping**
```python
.when(
    event_name.isin(MEMORY_BUFFER_OVERFLOW),
    F.struct(...)
)
```
- Similar pattern for buffer overflow events

#### **Lines 177-186: DELETE_PAGE Mapping**
```python
.when(
    event_name.isin(MEMORY_DELETE_PAGE),
    F.struct(...)
)
```
- Maps delete page events

#### **Lines 187-196: DISABLE_DEP Mapping**
```python
.when(
    event_name.isin(MEMORY_DISABLE_DEP),
    F.struct(...)
)
```
- Maps DEP bypass events

#### **Lines 197-206: MODIFY_PAGE Mapping**
```python
.when(
    event_name.isin(MEMORY_MODIFY_PAGE),
    F.struct(...)
)
```
- Maps memory modification events

#### **Lines 207-226: OTHER Mapping**
```python
.when(
    (event_name.isin(MEMORY_VMA_EVENTS)) & (memory_protection_flags == "4"),
    F.struct(...)
)
.when(
    event_name.isin(MEMORY_OTHER),
    F.struct(...)
)
```
- **First condition**: Virtual memory area events with protection flag "4" (Other)
- **Second condition**: Direct "other" memory events
- Both use `ACTIVITY_MAPPINGS['OTHER']`

#### **Lines 227-256: READ Mapping**
```python
.when(
    (event_name.isin(MEMORY_THREAD_MISMATCH_EVENTS)) & (thread_prev_mode_mismatch_op == "0"),
    F.struct(...)
)
.when(
    (event_name.isin(MEMORY_VMA_EVENTS)) & (memory_protection_flags == "1"),
    F.struct(...)
)
.when(
    event_name.isin(MEMORY_READ),
    F.struct(...)
)
```
- **First condition**: Thread mismatch with operation "0" (Read)
- **Second condition**: Virtual memory area with protection flag "1" (Read)
- **Third condition**: Direct read events
- All use `ACTIVITY_MAPPINGS['READ']`

#### **Lines 257-286: WRITE Mapping**
```python
.when(
    (event_name.isin(MEMORY_THREAD_MISMATCH_EVENTS)) & (thread_prev_mode_mismatch_op == "1"),
    F.struct(...)
)
.when(
    (event_name.isin(MEMORY_VMA_EVENTS)) & (memory_protection_flags == "2"),
    F.struct(...)
)
.when(
    event_name.isin(MEMORY_WRITE),
    F.struct(...)
)
```
- **First condition**: Thread mismatch with operation "1" (Write)
- **Second condition**: Virtual memory area with protection flag "2" (Write)
- **Third condition**: Direct write events
- All use `ACTIVITY_MAPPINGS['WRITE']`

#### **Lines 287-296: UNKNOWN (Default)**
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

### **Lines 298-334: Streaming DataFrame Creation**

#### **Line 299: Read Stream**
```python
df = spark.readStream.table(buffer_table)\
```
- **`readStream`**: Creates streaming DataFrame (not batch)
- **`.table(...)`**: Reads from Delta table as stream
- **`\`**: Line continuation for multi-line statement

#### **Lines 300-306: Filter Events**
```python
.filter(
    F.col("event_name").isin(MEMORY_ALL) |
    ((F.col("event_name") == "virtualmemoryarea") & 
     (F.col("value_map")["MemoryProtectionFlags"].isin(["1", "2", "4"]))) |
    ((F.col("event_name") == "threadpreviousmodemismatch") & 
     (F.col("value_map")["ThreadPreviousModeMismatchOperation"].isin(["0", "1"])))
)\
```
- Filters to memory activity events using three OR conditions:
  1. Events in `MEMORY_ALL` constant
  2. OR `virtualmemoryarea` events with `MemoryProtectionFlags` in ["1", "2", "4"]
  3. OR `threadpreviousmodemismatch` events with `ThreadPreviousModeMismatchOperation` in ["0", "1"]
- **`|`**: Logical OR operator
- **`&`**: Logical AND operator

#### **Lines 307-334: Select Columns**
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
        F.col("value_map")["MemoryProtectionFlags"].alias("MemoryProtectionFlags"),
        F.col("value_map")["ThreadPreviousModeMismatchOperation"].alias("ThreadPreviousModeMismatchOperation"),
        F.col("processed_time").alias("observed_time")
    )
```
- **`.select(...)`**: Selects and renames OCSF fields
- **`.alias(...)`**: Renames columns to match OCSF schema
- **`.cast("bigint")`**: Casts `action_id` to bigint type
- Extracts fields needed for classification
- **`observed_time`**: Uses `processed_time` from buffer as observation timestamp

---

### **Lines 336-342: Apply Classification Function**
```python
df = df.withColumn("type_struct", memory_activity_type(
    F.col("event_name"),
    F.col("MemoryProtectionFlags"),
    F.col("ThreadPreviousModeMismatchOperation")
))
```
- **`.withColumn(...)`**: Adds new column
- Applies `memory_activity_type()` function to classify events
- Creates `type_struct` column with OCSF type information

---

### **Lines 344-348: Extract Type Fields from Struct**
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

### **Lines 350-354: Add OCSF Constants**
```python
df = df.withColumn("category_uid", F.lit(OCSF_CONFIG['category_uid']).cast("bigint"))
df = df.withColumn("category_name", F.lit(OCSF_CONFIG['category_name']))
df = df.withColumn("class_uid", F.lit(OCSF_CONFIG['class_uid']).cast("bigint"))
df = df.withColumn("class_name", F.lit(OCSF_CONFIG['class_name']))
```
- Adds OCSF category and class information from `OCSF_CONFIG` dictionary
- Uses constants instead of hardcoded values

---

### **Lines 368-397: Final Column Selection**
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
- Note: No `user` or `user_result` columns (not applicable to Memory Activity)

---

### **Line 401: Select Final Columns**
```python
df = df.select(*[col for col in final_columns if col in df.columns])
```
- **`*[...]`**: Unpacks list as arguments to `select()`
- **`[col for col in ... if col in df.columns]`**: List comprehension to only select columns that exist
- Handles cases where some columns might not exist

---

### **Lines 403-413: Schema Enforcement**
```python
table_schema = spark.table(target_table).schema
actor_schema = table_schema["actor"].dataType
device_schema = table_schema["device"].dataType
metadata_schema = table_schema["metadata"].dataType
attactks_schema = table_schema["attacks"].dataType
unmapped_schema = table_schema["unmapped"].dataType
df = df.withColumn("actor", F.from_json(F.to_json("actor"), actor_schema))
df = df.withColumn("device", F.from_json(F.to_json("device"), device_schema))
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

### **Line 416: Add Processing Timestamp**
```python
df = df.withColumn("processed_time", F.current_timestamp())
```
- Adds `processed_time` column with current timestamp
- Tracks when the record was processed by this transformation

---

### **Lines 418-425: Write Stream to Table**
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

## Key Differences from new_unformated.py

1. **Streaming vs Batch**: Uses `readStream` instead of `spark.sql()`
2. **Checkpointing**: Enables fault tolerance with checkpoint location
3. **CLI Arguments**: Accepts command-line parameters for flexibility
4. **Constants**: Uses organized constants and dictionaries
5. **Correct Category**: Uses category_uid 1 (System Activity) instead of 4
6. **Schema Enforcement**: Enforces complex type schemas before write
7. **Production Ready**: Designed for scheduled/continuous processing

---

## OCSF Schema Reference

This script implements **OCSF Category 1: System Activity**, **Class 1004: Memory Activity**.

### Activity Type Mappings:
- **100401**: Memory Activity: Allocate Page (activity_id: 1)
- **100402**: Memory Activity: Modify Page (activity_id: 2)
- **100403**: Memory Activity: Delete Page (activity_id: 3)
- **100404**: Memory Activity: Buffer Overflow (activity_id: 4)
- **100405**: Memory Activity: Disable DEP (activity_id: 5)
- **100407**: Memory Activity: Read (activity_id: 7)
- **100408**: Memory Activity: Write (activity_id: 8)
- **100499**: Memory Activity: Other (activity_id: 99)
- **100400**: Memory Activity: Unknown (activity_id: 0)

---

## Memory Protection Flags

- **"1"**: Read operation
- **"2"**: Write operation
- **"4"**: Other/Unknown operation

---

## Thread Previous Mode Mismatch Operations

- **"0"**: Read operation
- **"1"**: Write operation

---

## Usage

### Command-Line Execution:
```bash
python working_new_formated.py --catalog_name security_dev --target_table_name memory_activity
```

### In Databricks Notebook:
```python
%python
# Arguments are passed via widget or notebook parameters
dbutils.widgets.text("catalog_name", "security_dev")
dbutils.widgets.text("target_table_name", "memory_activity")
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
