### Testing

- Hostile-backend fuzz target `FuzzAWSIAMRotateHostileIAM` for the AWS IAM rotation executor: no `DeleteAccessKey` before an intact `ListAccessKeys` reply naming the key, create before delete below the two-key cap, pristine liveness control. At the two-key cap only an Inactive key may be deleted before create (#5606).
