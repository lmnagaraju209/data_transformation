from pyspark.sql.functions import col, lit, when, lower, struct

event_name = lower(col("value_map")["event_simpleName"])
ad_action_type = col("value_map")["ActiveDirectoryAuditActionType"]
idp_policy_rule_action = col("value_map")["IdpPolicyRuleAction"]

def account_change_type(event_name, ad_action_type, idp_policy_rule_action):
    return (
        # Create
        when(event_name.isin(
            "opendirectorycreateuser",
            "useraccountcreated",
            "activedirectoryaccountcreated"
        ), struct(
            lit(300101).alias("type_uid"), lit("Account Change: Create").alias("type_name"),
            lit(1).alias("activity_id"), lit("Create").alias("activity_name")
        ))
        # Delete
        .when(event_name.isin(
            "opendirectorydeleteuser",
            "useraccountdeleted",
            "activedirectoryaccountdeleted"
        ), struct(
            lit(300106).alias("type_uid"), lit("Account Change: Delete").alias("type_name"),
            lit(6).alias("activity_id"), lit("Delete").alias("activity_name")
        ))
        # Disable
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
        # Enable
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
        # Lock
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
        # Other
        .when(event_name.isin(
            "localwindowsuserupdate",
            "activedirectoryaccountnameupdate",
            "activedirectoryaccountdepartmentupdate",
            "activedirectoryaccountouupdate"
        ), struct(
            lit(300199).alias("type_uid"), lit("Account Change: Other").alias("type_name"),
            lit(99).alias("activity_id"), lit("Other").alias("activity_name")
        ))
        # Password Change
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
        # Password Reset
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
        # Unlock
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
        # Unknown
        .otherwise(struct(
            lit(300100).alias("type_uid"), lit("Account Change: Unknown").alias("type_name"),
            lit(0).alias("activity_id"), lit("Unknown").alias("activity_name")
        ))
    )

base_Account_Change_df = (
    spark.sql("select * from security_dev.silver.crowdstrike_log_buffer where source ='Crowdstrike'")
     .filter(
         (
             lower(col("value_map")["event_simpleName"]).isin([
                 "opendirectorycreateuser",
                 "useraccountcreated",
                 "activedirectoryaccountcreated",
                 "opendirectorydeleteuser",
                 "useraccountdeleted",
                 "activedirectoryaccountdeleted",
                 "activedirectoryauditgroupmembermodified",
                 "activedirectoryauditusermodified",
                 "activedirectoryauditpasswordmodificationattempt",
                 "activedirectoryauditgroupmodified",
                 "activedirectoryaccountdisabled",
                 "activedirectoryaccountenabled",
                 "activedirectoryaccountlocked",
                 "localwindowsuserupdate",
                 "activedirectoryaccountnameupdate",
                 "activedirectoryaccountdepartmentupdate",
                 "activedirectoryaccountouupdate",
                 "opendirectorypasswordmodification",
                 "activedirectoryaccountpasswordupdate",
                 "idppolicyaccounteventrulematch",
                 "idppolicyalertrulematch",
                 "idppolicycloudaccessrulematch",
                 "idppolicyfederatedaccessrulematch",
                 "activedirectoryaccountunlocked"
             ])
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
        col("ocsf_dst_endpoint").alias("dst_endpoint"),
        #col("ocsf_query").alias("query"),
        #col("ocsf_query_info").alias("query_info"),
        col("ocsf_message").alias("message"),
        col("ocsf_metadata").alias("metadata"),
        col("ocsf_actor").alias("actor"),
        col("ocsf_user_result").alias("user_result"),
        #col("ocsf_app").alias("app"),
        #col("ocsf_auth_protocol").alias("auth_protocol"),
        #col("ocsf_auth_protocol_id").alias("auth_protocol_id"),
        #col("ocsf_api").alias("api"),
        #col("ocsf_answers").alias("answers"),
        #col("ocsf_connection_info").alias("connection_info"),
        col("ocsf_attacks").alias("attacks"),
        #col("ocsf_vulnerabilities").alias("vulnerabilities"),
        #col("ocsf_logon_type").alias("logon_type"),
        #col("ocsf_logon_type_id").alias("logon_type_id"),
        #col("ocsf_dce_rpc").alias("dce_rpc"),
        #col("ocsf_peripheral_device").alias("peripheral_device"),
        col("ocsf_policy").alias("policy"),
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
        col("value_map")["ActiveDirectoryAuditActionType"].alias("ActiveDirectoryAuditActionType"),
        col("value_map")["IdpPolicyRuleAction"].alias("IdpPolicyRuleAction")
    )
)

category_uid_col = lit(1)
category_name_col = lit("Account Change")
class_uid_col = lit(3001)
class_name_col = lit("Account Change")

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

display(account_change_table)
