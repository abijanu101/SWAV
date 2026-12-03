rule EICAR_Test_File
{
    meta:
        description = "EICAR antivirus test string"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule SWAV_Packed_Container
{
    meta:
        description = "SWAV packer container magic"
    strings:
        $magic = "SWAVPK01"
    condition:
        $magic at 0
}