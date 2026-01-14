# README: new_unformated.py - Line by Line Explanation

## Overview
This script performs **batch processing** to transform CrowdStrike security events into OCSF (Open Cybersecurity Schema Framework) format, specifically for **Memory Activity** events. It reads from a Delta table, filters memory-related events, classifies them by activity type, and outputs standardized OCSF-compliant data.

---

## Line-by-Line Explanation

### **Line 1: Imports**
```python
from pyspark.sql.functions import col, lit, when, lower, struct
```
- **`col`**: Creates column references for DataFrame operations
- **`lit`**: Creates literal (constant) values in DataFrames
- **`when`**: Conditional logic (like SQL CASE WHEN)
- **`lower`**: Converts strings to lowercase
- **`struct`**: Creates nested struct/object columns

---

### **Lines 3-5: Extract Event Fields from value_map**
```python
event_name = lower(col("value_map")["event_simpleName"])
memory_protection_flags = col("value_map")["MemoryProtectionFlags"]
thread_prev_mode_mismatch_op = col("value_map")["ThreadPreviousModeMismatchOperation"]
```
- **Line 3**: Extracts `event_simpleName` from the `value_map` column and converts it to lowercase for case-insensitive matching
- **Line 4**: Extracts `MemoryProtectionFlags` - numeric code indicating memory protection type (e.g., "1" = Read, "2" = Write, "4" = Other)
- **Line 5**: Extracts `ThreadPreviousModeMismatchOperation` - operation code for thread mode mismatch (e.g., "0" = Read, "1" = Write)

---

### **Lines 7-107: memory_activity_type() Function**
This function maps CrowdStrike event names and memory flags to OCSF Memory Activity types.

#### **Function Definition (Line 7)**
```python
def memory_activity_type(event_name, memory_protection_flags, thread_prev_mode_mismatch_op):
```
- Defines a function that takes three column expressions and returns a struct with OCSF type information

#### **Lines 9-19: ALLOCATE_PAGE Activity Mapping**
```python
when(
    event_name.isin(
        "syntheticvirtualmemoryarea",
        "allocvmetw"
    ),
    struct(
        lit(100401).alias("type_uid"), lit("Memory Activity: Allocate Page").alias("type_name"),
        lit(1).alias("activity_id"), lit("Allocate Page").alias("activity_name")
    )
)
```
- **`when(...)`**: Conditional check if event name matches memory allocation events
- **`isin(...)`**: Checks if event_name is in the list of allocation events
- **`struct(...)`**: Creates a struct with OCSF fields:
  - **`type_uid: 100401`**: OCSF type ID for "Memory Activity: Allocate Page"
  - **`type_name`**: Human-readable type name
  - **`activity_id: 1`**: OCSF activity ID for Allocate Page
  - **`activity_name`**: Human-readable activity name

#### **Lines 20-30: BUFFER_OVERFLOW Activity Mapping**
```python
.when(
    event_name.isin(
        "heapsprayattempt",
        "sehoverwriteattempt"
    ),
    struct(
        lit(100404).alias("type_uid"), lit("Memory Activity: Buffer Overflow").alias("type_name"),
        lit(4).alias("activity_id"), lit("Buffer Overflow").alias("activity_name")
    )
)
```
- Maps buffer overflow attack events to OCSF type 100404 (Buffer Overflow) with activity_id 4

#### **Lines 31-38: DELETE_PAGE Activity Mapping**
```python
.when(
    event_name == "nullpageunmapattempt",
    struct(
        lit(100403).alias("type_uid"), lit("Memory Activity: Delete Page").alias("type_name"),
        lit(3).alias("activity_id"), lit("Delete Page").alias("activity_name")
    )
)
```
- Maps null page unmap events to OCSF type 100403 (Delete Page) with activity_id 3

#### **Lines 39-49: DISABLE_DEP Activity Mapping**
```python
.when(
    event_name.isin(
        "userexceptiondep",
        "aslrbypassattempt"
    ),
    struct(
        lit(100405).alias("type_uid"), lit("Memory Activity: Disable DEP").alias("type_name"),
        lit(5).alias("activity_id"), lit("Disable DEP").alias("activity_name")
    )
)
```
- Maps DEP (Data Execution Prevention) bypass events to OCSF type 100405 (Disable DEP) with activity_id 5

#### **Lines 50-63: MODIFY_PAGE Activity Mapping**
```python
.when(
    event_name.isin(
        "kernelcallbacktablepatch",
        "kernelcallbacktableupdate",
        "memorylocked",
        "nullpageprotectionmodificationattempt",
        "protectvmetw"
    ),
    struct(
        lit(100402).alias("type_uid"), lit("Memory Activity: Modify Page").alias("type_name"),
        lit(2).alias("activity_id"), lit("Modify Page").alias("activity_name")
    )
)
```
- Maps memory modification events to OCSF type 100402 (Modify Page) with activity_id 2

#### **Lines 64-81: OTHER Activity Mapping**
```python
.when(
    (event_name == "virtualmemoryarea") & (memory_protection_flags == "4"),
    struct(
        lit(100499).alias("type_uid"), lit("Memory Activity: Other").alias("type_name"),
        lit(99).alias("activity_id"), lit("Other").alias("activity_name")
    )
)
.when(
    event_name.isin(
        "memoryadvise",
        "memoryclassificationtelemetry"
    ),
    struct(
        lit(100499).alias("type_uid"), lit("Memory Activity: Other").alias("type_name"),
        lit(99).alias("activity_id"), lit("Other").alias("activity_name")
    )
)
```
- **First condition**: `virtualmemoryarea` events with `MemoryProtectionFlags = "4"` (Other)
- **Second condition**: Direct "other" memory events
- Both map to OCSF type 100499 (Other) with activity_id 99

#### **Lines 82-91: READ Activity Mapping**
```python
.when(
    ((event_name == "threadpreviousmodemismatch") & (thread_prev_mode_mismatch_op == "0")) |
    ((event_name == "virtualmemoryarea") & (memory_protection_flags == "1")) |
    (event_name == "remoteprocessmemoryread"),
    struct(
        lit(100407).alias("type_uid"), lit("Memory Activity: Read").alias("type_name"),
        lit(7).alias("activity_id"), lit("Read").alias("activity_name")
    )
)
```
- **`|`**: Logical OR operator in PySpark
- **First condition**: Thread mismatch with operation "0" (Read)
- **Second condition**: Virtual memory area with protection flag "1" (Read)
- **Third condition**: Direct remote process memory read events
- All map to OCSF type 100407 (Read) with activity_id 7

#### **Lines 92-101: WRITE Activity Mapping**
```python
.when(
    ((event_name == "threadpreviousmodemismatch") & (thread_prev_mode_mismatch_op == "1")) |
    ((event_name == "virtualmemoryarea") & (memory_protection_flags == "2")) |
    (event_name == "remoteprocessmemorywrite"),
    struct(
        lit(100408).alias("type_uid"), lit("Memory Activity: Write").alias("type_name"),
        lit(8).alias("activity_id"), lit("Write").alias("activity_name")
    )
)
```
- **First condition**: Thread mismatch with operation "1" (Write)
- **Second condition**: Virtual memory area with protection flag "2" (Write)
- **Third condition**: Direct remote process memory write events
- All map to OCSF type 100408 (Write) with activity_id 8

#### **Lines 102-107: UNKNOWN Activity (Default)**
```python
.otherwise(struct(
    lit(100400).alias("type_uid"), lit("Memory Activity: Unknown").alias("type_name"),
    lit(0).alias("activity_id"), lit("Unknown").alias("activity_name")
))
```
- **`otherwise()`**: Default case when no conditions match
- Maps unmatched events to OCSF type 100400 (Unknown) with activity_id 0

---

### **Lines 109-196: Base DataFrame Creation**

#### **Lines 109-140: Read and Filter Data**
```python
base_Memory_Activity_df = (
    spark.sql("select * from security_dev.silver.crowdstrike_log_buffer where source ='Crowdstrike'")
     .filter(
         (
             lower(col("value_map")["event_simpleName"]).isin([
                 "syntheticvirtualmemoryarea",
                 "allocvmetw",
                 ...
             ])
         ) | (
             (lower(col("value_map")["event_simpleName"]) == "virtualmemoryarea") &
             (col("value_map")["MemoryProtectionFlags"].isin(["1", "2", "4"]))
         ) | (
             (lower(col("value_map")["event_simpleName"]) == "threadpreviousmodemismatch") &
             (col("value_map")["ThreadPreviousModeMismatchOperation"].isin(["0", "1"]))
         )
     )
```
- **`spark.sql(...)`**: Executes SQL query to read from Delta table
- **`.filter(...)`**: Filters rows with three OR conditions:
  1. Events in the main memory activity list
  2. OR `virtualmemoryarea` events with `MemoryProtectionFlags` in ["1", "2", "4"]
  3. OR `threadpreviousmodemismatch` events with `ThreadPreviousModeMismatchOperation` in ["0", "1"]
- **`|`**: Logical OR between filter conditions

#### **Lines 141-195: Select OCSF Fields**
```python
.select(
    col("ocsf_time").alias("time"),
    col("ocsf_status").alias("status"),
    col("ocsf_status_code").alias("status_code"),
    #col("ocsf_file").alias("file"),  # Commented out - not used
    ...
    col("ocsf_device").alias("device"),
    ...
    col("ocsf_actor").alias("actor"),
    ...
    col("ocsf_attacks").alias("attacks"),
    ...
    col("ocsf_action").alias("action"),
    col("ocsf_action_id").alias("action_id"),
    ...
    col("ocsf_end_time").alias("end_time"),
    col("ocsf_start_time").alias("start_time"),
    ...
    col("ocsf_unmapped").alias("unmapped"),
    col("value_map")["event_simpleName"].alias("event_simpleName"),
    col("value_map")["MemoryProtectionFlags"].alias("MemoryProtectionFlags"),
    col("value_map")["ThreadPreviousModeMismatchOperation"].alias("ThreadPreviousModeMismatchOperation")
)
```
- **`.select(...)`**: Selects and renames columns
- **`alias(...)`**: Renames columns (e.g., `ocsf_time` → `time`)
- Many fields are commented out (not needed for Memory Activity events)
- Extracts raw event fields needed for classification

---

### **Lines 198-201: OCSF Category and Class Constants**
```python
category_uid_col = lit(4)
category_name_col = lit("Memory Activity")
class_uid_col = lit(1004)
class_name_col = lit("Memory Activity")
```
- **`lit(...)`**: Creates literal constant columns
- **`category_uid = 4`**: **INCORRECT** - should be `1` (System Activity) according to OCSF
- **`class_uid = 1004`**: Correct OCSF class ID for Memory Activity
- **Note**: Category should be "System Activity" (category_uid: 1), not "Memory Activity"

---

### **Lines 203-219: Final Transformation**
```python
memory_activity_table = (
    base_Memory_Activity_df
    .withColumn("type_struct", memory_activity_type(
        lower(col("event_simpleName")),
        col("MemoryProtectionFlags"),
        col("ThreadPreviousModeMismatchOperation")
    ))
    .withColumn("type_uid", col("type_struct.type_uid"))
    .withColumn("type_name", col("type_struct.type_name"))
    .withColumn("activity_id", col("type_struct.activity_id"))
    .withColumn("activity_name", col("type_struct.activity_name"))
    .withColumn("category_uid", category_uid_col)
    .withColumn("category_name", category_name_col)
    .withColumn("class_uid", class_uid_col)
    .withColumn("class_name", class_name_col)
    .drop("event_simpleName", "MemoryProtectionFlags", "ThreadPreviousModeMismatchOperation", "type_struct")
)
```
- **`.withColumn("type_struct", ...)`**: Applies classification function, creates struct column
- **`.withColumn("type_uid", ...)`**: Extracts `type_uid` from struct using dot notation
- **`.withColumn("type_name", ...)`**: Extracts `type_name` from struct
- **`.withColumn("activity_id", ...)`**: Extracts `activity_id` from struct
- **`.withColumn("activity_name", ...)`**: Extracts `activity_name` from struct
- **`.withColumn("category_uid", ...)`**: Adds OCSF category UID (constant)
- **`.withColumn("category_name", ...)`**: Adds OCSF category name (constant)
- **`.withColumn("class_uid", ...)`**: Adds OCSF class UID (constant)
- **`.withColumn("class_name", ...)`**: Adds OCSF class name (constant)
- **`.drop(...)`**: Removes intermediate/temporary columns

---

### **Line 221: Display Result**
```python
display(memory_activity_table)
```
- **`display(...)`**: Databricks function to show DataFrame in notebook
- Outputs the final OCSF-formatted Memory Activity events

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

This script is designed for **batch processing** in a Databricks notebook:
1. Run the entire notebook
2. Reads all matching events from the buffer table
3. Transforms and displays results

**Note**: This is a one-time batch job, not suitable for continuous streaming.

---

## Known Issues

1. **Category UID**: Line 198 sets `category_uid = 4`, but according to OCSF schema, Memory Activity belongs to Category 1 (System Activity), not Category 4.
2. **Category Name**: Line 199 sets `category_name = "Memory Activity"`, but should be "System Activity".
