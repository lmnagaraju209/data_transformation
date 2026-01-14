from pyspark.sql import functions as F, types as T
import argparse

# Get catalog and table name from arguments 
catalog_name = "security_dev"
target_table_name = "account_change"
source_table_name = "crowdstrike_log_buffer"

parser = argparse.ArgumentParser()
parser.add_argument("--catalog_name", type=str, required=True)
parser.add_argument("--target_table_name", type=str, required=True)
args, unknown = parser.parse_known_args()
catalog_name = args.catalog_name
target_table_name = args.target_table_name

checkpoint_location = f"/Volumes/{catalog_name}/bronze/metadata/checkpoints/ocsf/{target_table_name}/crowdstrike/"



print(f"[INFO] Using catalog: {catalog_name}")
print(f"[INFO] source table name: {source_table_name}")
print(f"[INFO] target table name: {target_table_name}")
print(f"[INFO] checkpoint location: {checkpoint_location}")

buffer_table = f"{catalog_name}.silver.{source_table_name}"
target_table = f"{catalog_name}.silver.{target_table_name}"

# Explicitly disable Delta schema auto-merge for streaming writes
spark.conf.set("spark.databricks.delta.schema.autoMerge.enabled", "false")

# Comprehensive event lists based on original_transform.py account change logic
ACCOUNT_CREATE = [
    "opendirectorycreateuser",
    "useraccountcreated",
    "activedirectoryaccountcreated"
]

ACCOUNT_DELETE = [
    "opendirectorydeleteuser",
    "useraccountdeleted",
    "activedirectoryaccountdeleted"
]

ACCOUNT_DISABLE = [
    "activedirectoryaccountdisabled"
]

ACCOUNT_ENABLE = [
    "activedirectoryaccountenabled"
]

ACCOUNT_LOCK = [
    "activedirectoryauditusermodified",
    "activedirectoryaccountlocked"
]

ACCOUNT_OTHER = [
    "localwindowsuserupdate",
    "activedirectoryaccountnameupdate",
    "activedirectoryaccountdepartmentupdate",
    "activedirectoryaccountouupdate"
]

ACCOUNT_PASSWORD_CHANGE = [
    "opendirectorypasswordmodification",
    "activedirectoryaccountpasswordupdate"
]

ACCOUNT_UNLOCK = [
    "activedirectoryaccountunlocked"
]

# Events that require ActiveDirectoryAuditActionType check
ACCOUNT_AD_AUDIT_EVENTS = [
    "activedirectoryauditgroupmembermodified",
    "activedirectoryauditusermodified",
    "activedirectoryauditpasswordmodificationattempt",
    "activedirectoryauditgroupmodified"
]

# Events that require IdpPolicyRuleAction check
ACCOUNT_IDP_EVENTS = [
    "idppolicyaccounteventrulematch",
    "idppolicyalertrulematch",
    "idppolicycloudaccessrulematch",
    "idppolicyfederatedaccessrulematch"
]

ACCOUNT_ALL = (ACCOUNT_CREATE + ACCOUNT_DELETE + ACCOUNT_DISABLE + ACCOUNT_ENABLE + 
               ACCOUNT_LOCK + ACCOUNT_OTHER + ACCOUNT_PASSWORD_CHANGE + ACCOUNT_UNLOCK + 
               ACCOUNT_AD_AUDIT_EVENTS + ACCOUNT_IDP_EVENTS)

# OCSF configuration constants
OCSF_CONFIG = {
    'category_uid': 3,
    'category_name': 'Identity & Access Management',
    'class_uid': 3001,
    'class_name': 'Account Change',
    'severity_id': 0,
    'severity': 'Unknown'
}

# OCSF Activity Type Mappings
ACTIVITY_MAPPINGS = {
    'CREATE': {
        'type_uid': 300101,
        'type_name': 'Account Change: Create',
        'activity_id': 1,
        'activity_name': 'Create'
    },
    'ENABLE': {
        'type_uid': 300102,
        'type_name': 'Account Change: Enable',
        'activity_id': 2,
        'activity_name': 'Enable'
    },
    'PASSWORD_CHANGE': {
        'type_uid': 300103,
        'type_name': 'Account Change: Password Change',
        'activity_id': 3,
        'activity_name': 'Password Change'
    },
    'PASSWORD_RESET': {
        'type_uid': 300104,
        'type_name': 'Account Change: Password Reset',
        'activity_id': 4,
        'activity_name': 'Password Reset'
    },
    'DISABLE': {
        'type_uid': 300105,
        'type_name': 'Account Change: Disable',
        'activity_id': 5,
        'activity_name': 'Disable'
    },
    'DELETE': {
        'type_uid': 300106,
        'type_name': 'Account Change: Delete',
        'activity_id': 6,
        'activity_name': 'Delete'
    },
    'LOCK': {
        'type_uid': 300109,
        'type_name': 'Account Change: Lock',
        'activity_id': 9,
        'activity_name': 'Lock'
    },
    'UNLOCK': {
        'type_uid': 300112,
        'type_name': 'Account Change: Unlock',
        'activity_id': 12,
        'activity_name': 'Unlock'
    },
    'OTHER': {
        'type_uid': 300199,
        'type_name': 'Account Change: Other',
        'activity_id': 99,
        'activity_name': 'Other'
    },
    'UNKNOWN': {
        'type_uid': 300100,
        'type_name': 'Account Change: Unknown',
        'activity_id': 0,
        'activity_name': 'Unknown'
    }
}

# Define account_change_type function based on original_transform.py logic
def account_change_type(event_name, ad_action_type, idp_policy_rule_action):
    return (
        # Create
        F.when(
            event_name.isin(ACCOUNT_CREATE),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['CREATE']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['CREATE']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['CREATE']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['CREATE']['activity_name']).alias("activity_name")
            )
        )
        # Delete
        .when(
            event_name.isin(ACCOUNT_DELETE),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['DELETE']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['DELETE']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['DELETE']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['DELETE']['activity_name']).alias("activity_name")
            )
        )
        # Disable - AD Audit Events with action type 128
        .when(
            event_name.isin(ACCOUNT_AD_AUDIT_EVENTS) & (ad_action_type == "128"),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['DISABLE']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['DISABLE']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['DISABLE']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['DISABLE']['activity_name']).alias("activity_name")
            )
        )
        # Disable - Direct event
        .when(
            event_name.isin(ACCOUNT_DISABLE),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['DISABLE']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['DISABLE']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['DISABLE']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['DISABLE']['activity_name']).alias("activity_name")
            )
        )
        # Enable - AD Audit Events with action type 64
        .when(
            event_name.isin(ACCOUNT_AD_AUDIT_EVENTS) & (ad_action_type == "64"),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['ENABLE']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['ENABLE']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['ENABLE']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['ENABLE']['activity_name']).alias("activity_name")
            )
        )
        # Enable - Direct event
        .when(
            event_name.isin(ACCOUNT_ENABLE),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['ENABLE']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['ENABLE']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['ENABLE']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['ENABLE']['activity_name']).alias("activity_name")
            )
        )
        # Lock - AD Audit Events with action type 256 (excluding activedirectoryauditusermodified)
        .when(
            event_name.isin([e for e in ACCOUNT_AD_AUDIT_EVENTS if e != "activedirectoryauditusermodified"]) & (ad_action_type == "256"),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['LOCK']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['LOCK']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['LOCK']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['LOCK']['activity_name']).alias("activity_name")
            )
        )
        # Lock - activedirectoryauditusermodified (always Lock regardless of action type)
        .when(
            event_name == "activedirectoryauditusermodified",
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['LOCK']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['LOCK']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['LOCK']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['LOCK']['activity_name']).alias("activity_name")
            )
        )
        # Lock - Direct event
        .when(
            event_name.isin([e for e in ACCOUNT_LOCK if e != "activedirectoryauditusermodified"]),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['LOCK']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['LOCK']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['LOCK']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['LOCK']['activity_name']).alias("activity_name")
            )
        )
        # Other
        .when(
            event_name.isin(ACCOUNT_OTHER),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['OTHER']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['OTHER']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['OTHER']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['OTHER']['activity_name']).alias("activity_name")
            )
        )
        # Password Change - AD Audit Events with action type 16
        .when(
            event_name.isin(ACCOUNT_AD_AUDIT_EVENTS) & (ad_action_type == "16"),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['PASSWORD_CHANGE']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['PASSWORD_CHANGE']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['PASSWORD_CHANGE']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['PASSWORD_CHANGE']['activity_name']).alias("activity_name")
            )
        )
        # Password Change - Direct events
        .when(
            event_name.isin(ACCOUNT_PASSWORD_CHANGE),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['PASSWORD_CHANGE']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['PASSWORD_CHANGE']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['PASSWORD_CHANGE']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['PASSWORD_CHANGE']['activity_name']).alias("activity_name")
            )
        )
        # Password Reset - AD Audit Events with action type 32
        .when(
            event_name.isin(ACCOUNT_AD_AUDIT_EVENTS) & (ad_action_type == "32"),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['PASSWORD_RESET']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['PASSWORD_RESET']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['PASSWORD_RESET']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['PASSWORD_RESET']['activity_name']).alias("activity_name")
            )
        )
        # Password Reset - IDP Events with action 8
        .when(
            event_name.isin(ACCOUNT_IDP_EVENTS) & (idp_policy_rule_action == "8"),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['PASSWORD_RESET']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['PASSWORD_RESET']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['PASSWORD_RESET']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['PASSWORD_RESET']['activity_name']).alias("activity_name")
            )
        )
        # Unlock - AD Audit Events with action type 512
        .when(
            event_name.isin(ACCOUNT_AD_AUDIT_EVENTS) & (ad_action_type == "512"),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['UNLOCK']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['UNLOCK']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['UNLOCK']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['UNLOCK']['activity_name']).alias("activity_name")
            )
        )
        # Unlock - Direct event
        .when(
            event_name.isin(ACCOUNT_UNLOCK),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['UNLOCK']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['UNLOCK']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['UNLOCK']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['UNLOCK']['activity_name']).alias("activity_name")
            )
        )
        # Unknown
        .otherwise(
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['UNKNOWN']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['UNKNOWN']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['UNKNOWN']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['UNKNOWN']['activity_name']).alias("activity_name")
            )
        )
    )

# Updated filter logic based on original_transform.py account change logic (structured streaming)
df = spark.readStream.table(buffer_table)\
    .filter(
        F.col("event_name").isin(ACCOUNT_ALL)
    )\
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
                # Extract fields needed for account_change_type function
                F.col("value_map")["ActiveDirectoryAuditActionType"].alias("ActiveDirectoryAuditActionType"),
                F.col("value_map")["IdpPolicyRuleAction"].alias("IdpPolicyRuleAction"),
                # Timestamp tracking - observed_time from buffer's processed_time
                F.col("processed_time").alias("observed_time")
    )

# Apply account_change_type function to determine activity
# event_name has been lower-cased in buffer table
df = df.withColumn("type_struct", account_change_type(
    F.col("event_name"),
    F.col("ActiveDirectoryAuditActionType"),
    F.col("IdpPolicyRuleAction")
))

# Extract type_uid, type_name, activity_id, activity_name from struct
df = df.withColumn("type_uid", F.col("type_struct.type_uid").cast("bigint"))
df = df.withColumn("type_name", F.col("type_struct.type_name"))
df = df.withColumn("activity_id", F.col("type_struct.activity_id").cast("bigint"))
df = df.withColumn("activity_name", F.col("type_struct.activity_name"))

# Add remaining OCSF constants
df = df.withColumn("category_uid", F.lit(OCSF_CONFIG['category_uid']).cast("bigint"))
df = df.withColumn("category_name", F.lit(OCSF_CONFIG['category_name']))
df = df.withColumn("class_uid", F.lit(OCSF_CONFIG['class_uid']).cast("bigint"))
df = df.withColumn("class_name", F.lit(OCSF_CONFIG['class_name']))


# Extract user from actor
df = df.withColumn("user", F.col("actor.user"))

# Drop intermediate columns
# df = df.drop("event_simpleName", "ActiveDirectoryAuditActionType", "IdpPolicyRuleAction", "type_struct")



# ============================================================
# Select final columns matching the DDL schema
# ============================================================

# Keep only columns that match account change schema output + buffer passthrough fields
# All other DDL columns will be NULL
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

# Select only the columns we have data for
# Delta will handle missing columns as NULL based on table schema
df = df.select(*[col for col in final_columns if col in df.columns])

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

# Add processed_time at the end to capture full processing duration
df = df.withColumn("processed_time", F.current_timestamp())

query = (
        df.writeStream
            .option("checkpointLocation", checkpoint_location)
            .outputMode("append")
            .trigger(once=True)
            .toTable(target_table)
)
query.awaitTermination()