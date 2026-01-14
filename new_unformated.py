from pyspark.sql.functions import col, lit, when, lower, struct

event_name = lower(col("value_map")["event_simpleName"])
memory_protection_flags = col("value_map")["MemoryProtectionFlags"]
thread_prev_mode_mismatch_op = col("value_map")["ThreadPreviousModeMismatchOperation"]

def memory_activity_type(event_name, memory_protection_flags, thread_prev_mode_mismatch_op):
    return (
        # Allocate Page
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
        # Buffer Overflow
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
        # Delete Page
        .when(
            event_name == "nullpageunmapattempt",
            struct(
                lit(100403).alias("type_uid"), lit("Memory Activity: Delete Page").alias("type_name"),
                lit(3).alias("activity_id"), lit("Delete Page").alias("activity_name")
            )
        )
        # Disable DEP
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
        # Modify Page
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
        # Memory Activity: Other (VirtualMemoryArea & MemoryProtectionFlags=4 or MemoryAdvise or MemoryClassificationTelemetry)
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
        # Read
        .when(
            ((event_name == "threadpreviousmodemismatch") & (thread_prev_mode_mismatch_op == "0")) |
            ((event_name == "virtualmemoryarea") & (memory_protection_flags == "1")) |
            (event_name == "remoteprocessmemoryread"),
            struct(
                lit(100407).alias("type_uid"), lit("Memory Activity: Read").alias("type_name"),
                lit(7).alias("activity_id"), lit("Read").alias("activity_name")
            )
        )
        # Write
        .when(
            ((event_name == "threadpreviousmodemismatch") & (thread_prev_mode_mismatch_op == "1")) |
            ((event_name == "virtualmemoryarea") & (memory_protection_flags == "2")) |
            (event_name == "remoteprocessmemorywrite"),
            struct(
                lit(100408).alias("type_uid"), lit("Memory Activity: Write").alias("type_name"),
                lit(8).alias("activity_id"), lit("Write").alias("activity_name")
            )
        )
        # Unknown
        .otherwise(struct(
            lit(100400).alias("type_uid"), lit("Memory Activity: Unknown").alias("type_name"),
            lit(0).alias("activity_id"), lit("Unknown").alias("activity_name")
        ))
    )

base_Memory_Activity_df = (
    spark.sql("select * from security_dev.silver.crowdstrike_log_buffer where source ='Crowdstrike'")
     .filter(
         (
             lower(col("value_map")["event_simpleName"]).isin([
                 "syntheticvirtualmemoryarea",
                 "allocvmetw",
                 "heapsprayattempt",
                 "sehoverwriteattempt",
                 "nullpageunmapattempt",
                 "userexceptiondep",
                 "aslrbypassattempt",
                 "kernelcallbacktablepatch",
                 "kernelcallbacktableupdate",
                 "memorylocked",
                 "nullpageprotectionmodificationattempt",
                 "protectvmetw",
                 "memoryadvise",
                 "memoryclassificationtelemetry",
                 "threadpreviousmodemismatch",
                 "virtualmemoryarea",
                 "remoteprocessmemoryread",
                 "remoteprocessmemorywrite"
             ])
         ) | (
             (lower(col("value_map")["event_simpleName"]) == "virtualmemoryarea") &
             (col("value_map")["MemoryProtectionFlags"].isin(["1", "2", "4"]))
         ) | (
             (lower(col("value_map")["event_simpleName"]) == "threadpreviousmodemismatch") &
             (col("value_map")["ThreadPreviousModeMismatchOperation"].isin(["0", "1"]))
         )
     )
    .select(
        col("ocsf_time").alias("time"),
        col("ocsf_status").alias("status"),
        col("ocsf_status_code").alias("status_code"),
        #col("ocsf_file").alias("file"),
        #col("ocsf_file_result").alias("file_result"),
        #col("ocsf_finding_info").alias("finding_info"),
        col("ocsf_device").alias("device"),
        #col("ocsf_device").alias("src_endpoint"),
        #col("ocsf_dst_endpoint").alias("dst_endpoint"),
        #col("ocsf_query").alias("query"),
        #col("ocsf_query_info").alias("query_info"),
        col("ocsf_message").alias("message"),
        col("ocsf_metadata").alias("metadata"),
        col("ocsf_actor").alias("actor"),
        #col("ocsf_user_result").alias("user_result"),
        #col("ocsf_app").alias("app"),
        #col("ocsf_auth_protocol").alias("auth_protocol"),
        #col("ocsf_auth_protocol_id").alias("auth_protocol_id"),
        #col("ocsf_api").alias("api"),
        #col("ocsf_answers").alias("answers"),
        #ol("ocsf_connection_info").alias("connection_info"),
        col("ocsf_attacks").alias("attacks"),
        #col("ocsf_vulnerabilities").alias("vulnerabilities"),
        #col("ocsf_logon_type").alias("logon_type"),
        #col("ocsf_logon_type_id").alias("logon_type_id"),
        #col("ocsf_dce_rpc").alias("dce_rpc"),
        #col("ocsf_peripheral_device").alias("peripheral_device"),
        #col("ocsf_policy").alias("policy"),
        col("ocsf_action").alias("action"),
        col("ocsf_action_id").alias("action_id"),
        #col("ocsf_scan").alias("scan"),
        #col("ocsf_firewall_rule").alias("firewall_rule"),
        #col("ocsf_firewall_action").alias("firewall_action"),
        #col("ocsf_firewall_action_id").alias("firewall_action_id"),
        #col("ocsf_reg_value").alias("reg_value"),
        #col("ocsf_reg_key").alias("reg_key"),
        #col("ocsf_prev_reg_key").alias("prev_reg_key"),
        #col("ocsf_session").alias("session"),
        #col("ocsf_session").alias("session"),
        #col("ocsf_is_remote").alias("is_remote"),
        #col("ocsf_confidence").alias("confidence"),
        #col("ocsf_confidence_id").alias("confidence_id"),
        #col("ocsf_risk_score").alias("risk_score"),
        col("ocsf_end_time").alias("end_time"),
        col("ocsf_start_time").alias("start_time"),
        #col("ocsf_share").alias("share"),
        col("ocsf_status_detail").alias("status_detail"),
        #col("ocsf_job").alias("job"),
        #col("ocsf_database").alias("database"),
        col("ocsf_unmapped").alias("unmapped"),
        col("value_map")["event_simpleName"].alias("event_simpleName"),
        col("value_map")["MemoryProtectionFlags"].alias("MemoryProtectionFlags"),
        col("value_map")["ThreadPreviousModeMismatchOperation"].alias("ThreadPreviousModeMismatchOperation")
    )
)

category_uid_col = lit(4)
category_name_col = lit("Memory Activity")
class_uid_col = lit(1004)
class_name_col = lit("Memory Activity")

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

display(memory_activity_table)
