### Testing

- Hostile-backend fuzz target `FuzzAWSIAMRotateHostileIAM` for the AWS IAM rotation executor: no `DeleteAccessKey` before an intact `ListAccessKeys` reply naming the key, create before delete below the two-key cap, pristine liveness control. The delete-before-create gap at the cap is a Known entry (#5606).
