from pyspark.sql import functions as F, types as T
import argparse

# Get catalog and table name from arguments 
catalog_name = "security_dev"
target_table_name = "memory_activity"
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

# Comprehensive event lists based on new_unformated.py memory activity logic
MEMORY_ALLOCATE_PAGE = [
    "syntheticvirtualmemoryarea",
    "allocvmetw"
]

MEMORY_BUFFER_OVERFLOW = [
    "heapsprayattempt",
    "sehoverwriteattempt"
]

MEMORY_DELETE_PAGE = [
    "nullpageunmapattempt"
]

MEMORY_DISABLE_DEP = [
    "userexceptiondep",
    "aslrbypassattempt"
]

MEMORY_MODIFY_PAGE = [
    "kernelcallbacktablepatch",
    "kernelcallbacktableupdate",
    "memorylocked",
    "nullpageprotectionmodificationattempt",
    "protectvmetw"
]

MEMORY_OTHER = [
    "memoryadvise",
    "memoryclassificationtelemetry"
]

MEMORY_READ = [
    "remoteprocessmemoryread"
]

MEMORY_WRITE = [
    "remoteprocessmemorywrite"
]

# Events that require MemoryProtectionFlags check
MEMORY_VMA_EVENTS = [
    "virtualmemoryarea"
]

# Events that require ThreadPreviousModeMismatchOperation check
MEMORY_THREAD_MISMATCH_EVENTS = [
    "threadpreviousmodemismatch"
]

MEMORY_ALL = (MEMORY_ALLOCATE_PAGE + MEMORY_BUFFER_OVERFLOW + MEMORY_DELETE_PAGE + 
              MEMORY_DISABLE_DEP + MEMORY_MODIFY_PAGE + MEMORY_OTHER + MEMORY_READ + 
              MEMORY_WRITE + MEMORY_VMA_EVENTS + MEMORY_THREAD_MISMATCH_EVENTS)

# OCSF configuration constants
OCSF_CONFIG = {
    'category_uid': 1,
    'category_name': 'System Activity',
    'class_uid': 1004,
    'class_name': 'Memory Activity',
    'severity_id': 0,
    'severity': 'Unknown'
}

# OCSF Activity Type Mappings
ACTIVITY_MAPPINGS = {
    'ALLOCATE_PAGE': {
        'type_uid': 100401,
        'type_name': 'Memory Activity: Allocate Page',
        'activity_id': 1,
        'activity_name': 'Allocate Page'
    },
    'MODIFY_PAGE': {
        'type_uid': 100402,
        'type_name': 'Memory Activity: Modify Page',
        'activity_id': 2,
        'activity_name': 'Modify Page'
    },
    'DELETE_PAGE': {
        'type_uid': 100403,
        'type_name': 'Memory Activity: Delete Page',
        'activity_id': 3,
        'activity_name': 'Delete Page'
    },
    'BUFFER_OVERFLOW': {
        'type_uid': 100404,
        'type_name': 'Memory Activity: Buffer Overflow',
        'activity_id': 4,
        'activity_name': 'Buffer Overflow'
    },
    'DISABLE_DEP': {
        'type_uid': 100405,
        'type_name': 'Memory Activity: Disable DEP',
        'activity_id': 5,
        'activity_name': 'Disable DEP'
    },
    'READ': {
        'type_uid': 100407,
        'type_name': 'Memory Activity: Read',
        'activity_id': 7,
        'activity_name': 'Read'
    },
    'WRITE': {
        'type_uid': 100408,
        'type_name': 'Memory Activity: Write',
        'activity_id': 8,
        'activity_name': 'Write'
    },
    'OTHER': {
        'type_uid': 100499,
        'type_name': 'Memory Activity: Other',
        'activity_id': 99,
        'activity_name': 'Other'
    },
    'UNKNOWN': {
        'type_uid': 100400,
        'type_name': 'Memory Activity: Unknown',
        'activity_id': 0,
        'activity_name': 'Unknown'
    }
}

# Define memory_activity_type function based on new_unformated.py logic
def memory_activity_type(event_name, memory_protection_flags, thread_prev_mode_mismatch_op):
    return (
        # Allocate Page
        F.when(
            event_name.isin(MEMORY_ALLOCATE_PAGE),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['ALLOCATE_PAGE']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['ALLOCATE_PAGE']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['ALLOCATE_PAGE']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['ALLOCATE_PAGE']['activity_name']).alias("activity_name")
            )
        )
        # Buffer Overflow
        .when(
            event_name.isin(MEMORY_BUFFER_OVERFLOW),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['BUFFER_OVERFLOW']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['BUFFER_OVERFLOW']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['BUFFER_OVERFLOW']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['BUFFER_OVERFLOW']['activity_name']).alias("activity_name")
            )
        )
        # Delete Page
        .when(
            event_name.isin(MEMORY_DELETE_PAGE),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['DELETE_PAGE']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['DELETE_PAGE']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['DELETE_PAGE']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['DELETE_PAGE']['activity_name']).alias("activity_name")
            )
        )
        # Disable DEP
        .when(
            event_name.isin(MEMORY_DISABLE_DEP),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['DISABLE_DEP']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['DISABLE_DEP']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['DISABLE_DEP']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['DISABLE_DEP']['activity_name']).alias("activity_name")
            )
        )
        # Modify Page
        .when(
            event_name.isin(MEMORY_MODIFY_PAGE),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['MODIFY_PAGE']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['MODIFY_PAGE']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['MODIFY_PAGE']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['MODIFY_PAGE']['activity_name']).alias("activity_name")
            )
        )
        # Other - VirtualMemoryArea with MemoryProtectionFlags=4
        .when(
            (event_name.isin(MEMORY_VMA_EVENTS)) & (memory_protection_flags == "4"),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['OTHER']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['OTHER']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['OTHER']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['OTHER']['activity_name']).alias("activity_name")
            )
        )
        # Other - Direct events
        .when(
            event_name.isin(MEMORY_OTHER),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['OTHER']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['OTHER']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['OTHER']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['OTHER']['activity_name']).alias("activity_name")
            )
        )
        # Read - ThreadPreviousModeMismatch with operation 0
        .when(
            (event_name.isin(MEMORY_THREAD_MISMATCH_EVENTS)) & (thread_prev_mode_mismatch_op == "0"),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['READ']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['READ']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['READ']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['READ']['activity_name']).alias("activity_name")
            )
        )
        # Read - VirtualMemoryArea with MemoryProtectionFlags=1
        .when(
            (event_name.isin(MEMORY_VMA_EVENTS)) & (memory_protection_flags == "1"),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['READ']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['READ']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['READ']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['READ']['activity_name']).alias("activity_name")
            )
        )
        # Read - Direct event
        .when(
            event_name.isin(MEMORY_READ),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['READ']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['READ']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['READ']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['READ']['activity_name']).alias("activity_name")
            )
        )
        # Write - ThreadPreviousModeMismatch with operation 1
        .when(
            (event_name.isin(MEMORY_THREAD_MISMATCH_EVENTS)) & (thread_prev_mode_mismatch_op == "1"),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['WRITE']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['WRITE']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['WRITE']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['WRITE']['activity_name']).alias("activity_name")
            )
        )
        # Write - VirtualMemoryArea with MemoryProtectionFlags=2
        .when(
            (event_name.isin(MEMORY_VMA_EVENTS)) & (memory_protection_flags == "2"),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['WRITE']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['WRITE']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['WRITE']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['WRITE']['activity_name']).alias("activity_name")
            )
        )
        # Write - Direct event
        .when(
            event_name.isin(MEMORY_WRITE),
            F.struct(
                F.lit(ACTIVITY_MAPPINGS['WRITE']['type_uid']).alias("type_uid"), 
                F.lit(ACTIVITY_MAPPINGS['WRITE']['type_name']).alias("type_name"),
                F.lit(ACTIVITY_MAPPINGS['WRITE']['activity_id']).alias("activity_id"), 
                F.lit(ACTIVITY_MAPPINGS['WRITE']['activity_name']).alias("activity_name")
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

# Updated filter logic based on new_unformated.py memory activity logic (structured streaming)
df = spark.readStream.table(buffer_table)\
    .filter(
        F.col("event_name").isin(MEMORY_ALL) |
        ((F.col("event_name") == "virtualmemoryarea") & 
         (F.col("value_map")["MemoryProtectionFlags"].isin(["1", "2", "4"]))) |
        ((F.col("event_name") == "threadpreviousmodemismatch") & 
         (F.col("value_map")["ThreadPreviousModeMismatchOperation"].isin(["0", "1"])))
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
            # Extract fields needed for memory_activity_type function
            F.col("value_map")["MemoryProtectionFlags"].alias("MemoryProtectionFlags"),
            F.col("value_map")["ThreadPreviousModeMismatchOperation"].alias("ThreadPreviousModeMismatchOperation"),
            # Timestamp tracking - observed_time from buffer's processed_time
            F.col("processed_time").alias("observed_time")
    )

# Apply memory_activity_type function to determine activity
# event_name has been lower-cased in buffer table
df = df.withColumn("type_struct", memory_activity_type(
    F.col("event_name"),
    F.col("MemoryProtectionFlags"),
    F.col("ThreadPreviousModeMismatchOperation")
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


# Drop intermediate columns
# df = df.drop("event_simpleName", "MemoryProtectionFlags", "ThreadPreviousModeMismatchOperation", "type_struct")



# ============================================================
# Select final columns matching the DDL schema
# ============================================================

# Keep only columns that match memory activity schema output + buffer passthrough fields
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
metadata_schema = table_schema["metadata"].dataType
attactks_schema = table_schema["attacks"].dataType
unmapped_schema = table_schema["unmapped"].dataType
df = df.withColumn("actor", F.from_json(F.to_json("actor"), actor_schema))
df = df.withColumn("device", F.from_json(F.to_json("device"), device_schema))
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
