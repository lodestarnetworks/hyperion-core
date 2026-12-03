from pycrate_asn1dir import LPP
import sys
m=LPP.LPP_PDU_Definitions.LPP_Message
def encode(t,n,p):
 x={'transactionID': {'initiator':'locationServer','transactionNumber':n},'endTransaction':True,'lpp-MessageBody':('c1',(t,{'criticalExtensions':('c1',(t+'-r9',p))}))}
 m.set_val(x)
 return m.to_uper().hex()
print(encode('provideCapabilities',0,{'a-gnss-ProvideCapabilities':{'gnss-SupportList':[{'gnss-ID':{'gnss-id':'gps'},'agnss-Modes':{'posModes':(3,2)},'gnss-Signals':{'gnss-SignalIDs':(128,8)},'adr-Support':False,'velocityMeasurementSupport':False}]}}))
print(encode('provideLocationInformation',1,{'commonIEsProvideLocationInformation':{'locationEstimate':('ellipsoidPointWithUncertaintyCircle',{'latitudeSign':'north','degreesLatitude':4194304,'degreesLongitude':-4194304,'uncertainty':19})},'a-gnss-ProvideLocationInformation':{'gnss-LocationInformation':{'measurementReferenceTime':{'gnss-TOD-msec':10,'gnss-TimeID':{'gnss-id':'gps'}},'agnss-List':{'gnss-ids':(1,1)}}}}))
