<group name="abuseipdb,">
  <rule id="100004" level="10">
    <decoded_as>json</decoded_as>
    <field name="integration">custom-abuseipdb</field>
    <field name="abuseipdb.source.rule" type="pcre2">^(100002|110001)$</field>
    <field name="abuseipdb.abuse_confidence_score" negate="yes">^0$</field>
    <description>AbuseIPDB: SSH authentication failed from $(abuseipdb.source.srcip) ($(abuseipdb.abuse_confidence_score)% confidence).</description>
    <group>authentication_failed,pci_dss_10.2.4,pci_dss_10.2.5,</group>
  </rule>

  <rule id="100005" level="14">
    <decoded_as>json</decoded_as>
    <field name="integration">custom-abuseipdb</field>
    <field name="abuseipdb.source.rule" type="pcre2">^100003$</field>
    <field name="abuseipdb.abuse_confidence_score" negate="yes">^0$</field>
    <description>AbuseIPDB: SSH authentication succeeded from $(abuseipdb.source.srcip) ($(abuseipdb.abuse_confidence_score)% confidence).</description>
    <group>authentication_success,pci_dss_10.2.4,pci_dss_10.2.5,</group>
  </rule>

  <rule id="100006" level="12">
    <if_sid>100004</if_sid>
    <decoded_as>json</decoded_as>
    <field name="integration">custom-abuseipdb</field>
    <field name="abuseipdb.abuse_confidence_score" type="pcre2">^(8[0-9]|9[0-9]|100)$</field>
    <description>AbuseIPDB: blocking high risk IP $(abuseipdb.source.srcip) ($(abuseipdb.abuse_confidence_score)% confidence).</description>
    <group>authentication_failed,pci_dss_10.2.4,pci_dss_10.2.5,</group>
  </rule>
</group>
