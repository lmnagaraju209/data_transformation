# README: unformated.py - Line by Line Explanation

## Overview
This script performs **batch processing** to transform CrowdStrike security events into OCSF (Open Cybersecurity Schema Framework) format, specifically for **Account Change** events. It reads from a Delta table, filters account-related events, classifies them by activity type, and outputs standardized OCSF-compliant data.

---

## Line-by-Line Explanation

### **Lines 1-2: Imports**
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
ad_action_type = col("value_map")["ActiveDirectoryAuditActionType"]
idp_policy_rule_action = col("value_map")["IdpPolicyRuleAction"]
```
- **Line 3**: Extracts `event_simpleName` from the `value_map` column and converts it to lowercase for case-insensitive matching
- **Line 4**: Extracts `ActiveDirectoryAuditActionType` - numeric code indicating AD action type (e.g., "128" = Disable, "64" = Enable)
- **Line 5**: Extracts `IdpPolicyRuleAction` - IDP (Identity Provider) policy rule action code

---

### **Lines 7-151: account_change_type() Function**
This function maps CrowdStrike event names and action types to OCSF Account Change activity types.

#### **Function Definition (Line 7)**
```python
def account_change_type(event_name, ad_action_type, idp_policy_rule_action):
```
- Defines a function that takes three column expressions and returns a struct with OCSF type information

#### **Lines 9-17: CREATE Activity Mapping**
```python
when(event_name.isin(
    "opendirectorycreateuser",
    "useraccountcreated",
    "activedirectoryaccountcreated"
), struct(
    lit(300101).alias("type_uid"), lit("Account Change: Create").alias("type_name"),
    lit(1).alias("activity_id"), lit("Create").alias("activity_name")
))
```
- **`when(...)`**: Conditional check if event name matches account creation events
- **`isin(...)`**: Checks if event_name is in the list of creation events
- **`struct(...)`**: Creates a struct with OCSF fields:
  - **`type_uid: 300101`**: OCSF type ID for "Account Change: Create"
  - **`type_name`**: Human-readable type name
  - **`activity_id: 1`**: OCSF activity ID for Create
  - **`activity_name`**: Human-readable activity name

#### **Lines 18-26: DELETE Activity Mapping**
```python
.when(event_name.isin(
    "opendirectorydeleteuser",
    "useraccountdeleted",
    "activedirectoryaccountdeleted"
), struct(
    lit(300106).alias("type_uid"), lit("Account Change: Delete").alias("type_name"),
    lit(6).alias("activity_id"), lit("Delete").alias("activity_name")
))
```
- Chains another condition using `.when()` (chained conditions)
- Maps deletion events to OCSF type 300106 (Delete) with activity_id 6

#### **Lines 27-42: DISABLE Activity Mapping**
```python
.when(
    (event_name.isin(
        "activedirectoryauditgroupmembermodified",
        "activedirectoryauditusermodified",
        "activedirectoryauditpasswordmodificationattempt",
        "activedirectoryauditgroupmodified"
    )) & (ad_action_type == "128"), struct(
        lit(300105).alias("type_uid"), lit("Account Change: Disable").alias("type_name"),
        lit(5).alias("activity_id"), lit("Disable").alias("activity_name")
    )
)
.when(event_name == "activedirectoryaccountdisabled", struct(
    lit(300105).alias("type_uid"), lit("Account Change: Disable").alias("type_name"),
    lit(5).alias("activity_id"), lit("Disable").alias("activity_name")
))
```
- **First condition**: Checks if event is an AD audit event AND action type is "128" (Disable)
- **`&`**: Logical AND operator in PySpark
- **Second condition**: Direct check for `activedirectoryaccountdisabled` event
- Both map to OCSF type 300105 (Disable) with activity_id 5

#### **Lines 43-58: ENABLE Activity Mapping**
```python
.when(
    (event_name.isin(
        "activedirectoryauditgroupmembermodified",
        "activedirectoryauditusermodified",
        "activedirectoryauditpasswordmodificationattempt",
        "activedirectoryauditgroupmodified"
    )) & (ad_action_type == "64"), struct(
        lit(300102).alias("type_uid"), lit("Account Change: Enable").alias("type_name"),
        lit(2).alias("activity_id"), lit("Enable").alias("activity_name")
    )
)
.when(event_name == "activedirectoryaccountenabled", struct(
    lit(300102).alias("type_uid"), lit("Account Change: Enable").alias("type_name"),
    lit(2).alias("activity_id"), lit("Enable").alias("activity_name")
))
```
- Similar logic to Disable, but checks for action type "64" (Enable)
- Maps to OCSF type 300102 (Enable) with activity_id 2

#### **Lines 59-77: LOCK Activity Mapping**
```python
.when(
    (event_name.isin(
        "activedirectoryauditgroupmembermodified",
        "activedirectoryauditpasswordmodificationattempt",
        "activedirectoryauditgroupmodified"
    )) & (ad_action_type == "256"), struct(
        lit(300109).alias("type_uid"), lit("Account Change: Lock").alias("type_name"),
        lit(9).alias("activity_id"), lit("Lock").alias("activity_name")
    )
)
.when(event_name == "activedirectoryauditusermodified", struct(
    lit(300109).alias("type_uid"), lit("Account Change: Lock").alias("type_name"),
    lit(9).alias("activity_id"), lit("Lock").alias("activity_name")
))
.when(event_name == "activedirectoryaccountlocked", struct(
    lit(300109).alias("type_uid"), lit("Account Change: Lock").alias("type_name"),
    lit(9).alias("activity_id"), lit("Lock").alias("activity_name")
))
```
- Checks for action type "256" (Lock) OR direct lock events
- Maps to OCSF type 300109 (Lock) with activity_id 9
- Note: `activedirectoryauditusermodified` always maps to Lock (special case)

#### **Lines 78-87: OTHER Activity Mapping**
```python
.when(event_name.isin(
    "localwindowsuserupdate",
    "activedirectoryaccountnameupdate",
    "activedirectoryaccountdepartmentupdate",
    "activedirectoryaccountouupdate"
), struct(
    lit(300199).alias("type_uid"), lit("Account Change: Other").alias("type_name"),
    lit(99).alias("activity_id"), lit("Other").alias("activity_name")
))
```
- Maps miscellaneous account update events (name, department, OU changes)
- Maps to OCSF type 300199 (Other) with activity_id 99

#### **Lines 88-106: PASSWORD_CHANGE Activity Mapping**
```python
.when(
    (event_name.isin(
        "activedirectoryauditgroupmembermodified",
        "activedirectoryauditusermodified",
        "activedirectoryauditpasswordmodificationattempt",
        "activedirectoryauditgroupmodified"
    )) & (ad_action_type == "16"), struct(
        lit(300103).alias("type_uid"), lit("Account Change: Password Change").alias("type_name"),
        lit(3).alias("activity_id"), lit("Password Change").alias("activity_name")
    )
)
.when(event_name.isin(
    "opendirectorypasswordmodification",
    "activedirectoryaccountpasswordupdate"
), struct(
    lit(300103).alias("type_uid"), lit("Account Change: Password Change").alias("type_name"),
    lit(3).alias("activity_id"), lit("Password Change").alias("activity_name")
))
```
- Checks for action type "16" (Password Change) OR direct password modification events
- Maps to OCSF type 300103 (Password Change) with activity_id 3

#### **Lines 107-129: PASSWORD_RESET Activity Mapping**
```python
.when(
    (event_name.isin(
        "activedirectoryauditgroupmembermodified",
        "activedirectoryauditusermodified",
        "activedirectoryauditpasswordmodificationattempt",
        "activedirectoryauditgroupmodified"
    )) & (ad_action_type == "32"), struct(
        lit(300104).alias("type_uid"), lit("Account Change: Password Reset").alias("type_name"),
        lit(4).alias("activity_id"), lit("Password Reset").alias("activity_name")
    )
)
.when(
    (event_name.isin(
        "idppolicyaccounteventrulematch",
        "idppolicyalertrulematch",
        "idppolicycloudaccessrulematch",
        "idppolicyfederatedaccessrulematch"
    )) & (idp_policy_rule_action == "8"), struct(
        lit(300104).alias("type_uid"), lit("Account Change: Password Reset").alias("type_name"),
        lit(4).alias("activity_id"), lit("Password Reset").alias("activity_name")
    )
)
```
- Checks for action type "32" (Password Reset) OR IDP policy action "8"
- Maps to OCSF type 300104 (Password Reset) with activity_id 4

#### **Lines 130-145: UNLOCK Activity Mapping**
```python
.when(
    (event_name.isin(
        "activedirectoryauditgroupmembermodified",
        "activedirectoryauditusermodified",
        "activedirectoryauditpasswordmodificationattempt",
        "activedirectoryauditgroupmodified"
    )) & (ad_action_type == "512"), struct(
        lit(300112).alias("type_uid"), lit("Account Change: Unlock").alias("type_name"),
        lit(12).alias("activity_id"), lit("Unlock").alias("activity_name")
    )
)
.when(event_name == "activedirectoryaccountunlocked", struct(
    lit(300112).alias("type_uid"), lit("Account Change: Unlock").alias("type_name"),
    lit(12).alias("activity_id"), lit("Unlock").alias("activity_name")
))
```
- Checks for action type "512" (Unlock) OR direct unlock events
- Maps to OCSF type 300112 (Unlock) with activity_id 12

#### **Lines 146-150: UNKNOWN Activity (Default)**
```python
.otherwise(struct(
    lit(300100).alias("type_uid"), lit("Account Change: Unknown").alias("type_name"),
    lit(0).alias("activity_id"), lit("Unknown").alias("activity_name")
))
```
- **`otherwise()`**: Default case when no conditions match
- Maps unmatched events to OCSF type 300100 (Unknown) with activity_id 0

---

### **Lines 153-238: Base DataFrame Creation**

#### **Lines 153-184: Read and Filter Data**
```python
base_Account_Change_df = (
    spark.sql("select * from security_dev.silver.crowdstrike_log_buffer where source ='Crowdstrike'")
     .filter(
         (
             lower(col("value_map")["event_simpleName"]).isin([
                 "opendirectorycreateuser",
                 "useraccountcreated",
                 ...
             ])
         )
     )
```
- **`spark.sql(...)`**: Executes SQL query to read from Delta table
- **`.filter(...)`**: Filters rows to only account change events
- **`lower(...).isin([...])`**: Case-insensitive check against list of event names
- Includes all event types: create, delete, disable, enable, lock, password changes, etc.

#### **Lines 185-237: Select OCSF Fields**
```python
.select(
    col("ocsf_time").alias("time"),
    col("ocsf_status").alias("status"),
    col("ocsf_status_code").alias("status_code"),
    #col("ocsf_file").alias("file"),  # Commented out - not used
    ...
    col("ocsf_device").alias("device"),
    col("ocsf_dst_endpoint").alias("dst_endpoint"),
    ...
    col("ocsf_actor").alias("actor"),
    col("ocsf_user_result").alias("user_result"),
    ...
    col("ocsf_attacks").alias("attacks"),
    ...
    col("ocsf_policy").alias("policy"),
    col("ocsf_action").alias("action"),
    col("ocsf_action_id").alias("action_id"),
    ...
    col("ocsf_end_time").alias("end_time"),
    col("ocsf_start_time").alias("start_time"),
    ...
    col("ocsf_unmapped").alias("unmapped"),
    col("value_map")["event_simpleName"].alias("event_simpleName"),
    col("value_map")["ActiveDirectoryAuditActionType"].alias("ActiveDirectoryAuditActionType"),
    col("value_map")["IdpPolicyRuleAction"].alias("IdpPolicyRuleAction")
)
```
- **`.select(...)`**: Selects and renames columns
- **`alias(...)`**: Renames columns (e.g., `ocsf_time` → `time`)
- Many fields are commented out (not needed for Account Change events)
- Extracts raw event fields needed for classification

---

### **Lines 240-243: OCSF Category and Class Constants**
```python
category_uid_col = lit(1)
category_name_col = lit("Account Change")
class_uid_col = lit(3001)
class_name_col = lit("Account Change")
```
- **`lit(...)`**: Creates literal constant columns
- **Note**: `category_uid = 1` is **INCORRECT** - should be `3` (Identity & Access Management)
- **`class_uid = 3001`**: Correct OCSF class ID for Account Change

---

### **Lines 245-262: Final Transformation**
```python
account_change_table = (
    base_Account_Change_df
    .withColumn("user", col("actor.user"))
    .withColumn("type_struct", account_change_type(
        lower(col("event_simpleName")),
        col("ActiveDirectoryAuditActionType"),
        col("IdpPolicyRuleAction")
    ))
    .withColumn("type_uid", col("type_struct.type_uid"))
    .withColumn("type_name", col("type_struct.type_name"))
    .withColumn("activity_id", col("type_struct.activity_id"))
    .withColumn("activity_name", col("type_struct.activity_name"))
    .withColumn("category_uid", category_uid_col)
    .withColumn("category_name", category_name_col)
    .withColumn("class_uid", class_uid_col)
    .withColumn("class_name", class_name_col)
    .drop("event_simpleName", "ActiveDirectoryAuditActionType", "IdpPolicyRuleAction", "type_struct")
)
```
- **`.withColumn("user", ...)`**: Extracts user object from actor struct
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

### **Line 264: Display Result**
```python
display(account_change_table)
```
- **`display(...)`**: Databricks function to show DataFrame in notebook
- Outputs the final OCSF-formatted Account Change events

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

This script is designed for **batch processing** in a Databricks notebook:
1. Run the entire notebook
2. Reads all matching events from the buffer table
3. Transforms and displays results

**Note**: This is a one-time batch job, not suitable for continuous streaming.
