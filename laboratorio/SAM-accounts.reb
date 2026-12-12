Description: TFM local accounts (SAM)
Author: TFM forense-mcp
Version: 1
Id: 3f6c2a5e-8d41-4b7a-9c0e-5a1d2b3c4e60
Keys:
    -
        Description: Local account names (one subkey per account; the value type is the RID)
        HiveType: SAM
        Category: Accounts
        KeyPath: SAM\Domains\Account\Users\Names
        Recursive: true
        Comment: "Local accounts"
